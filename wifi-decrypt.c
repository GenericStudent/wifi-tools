/* wifi-decrypt.c
 *
 * Decrypt WPA/WPA2-PSK (CCMP / TKIP) 802.11 captures with a known passphrase,
 * auto-detecting the SSID, deriving session keys from captured EAPOL 4-way
 * handshakes (or reusing keys from the persistent store), and writing a pcap in
 * which the protected data frames appear decrypted, as if unencrypted.
 *
 * See the plan / README for design. Single external dependency: libcrypto.
 */
#define _GNU_SOURCE
#include "crypto.h"
#include "store.h"
#include "dot11.h"
#include "crack.h"
#include <dirent.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <pthread.h>
#include <stdatomic.h>
#include <termios.h>
#include <poll.h>
#include <sys/ioctl.h>

/* Byte readers, DLT values, dot11_t and the 802.11 parsing/crypto helpers all
 * come from the shared dot11 module. */

/* ================================================================== */
/* globals / options                                                  */
/* ================================================================== */
typedef struct {
    const char *passphrases[32]; int n_pass;
    int   url_decode;       /* --url-decode: percent-decode -p and wordlists */
    const char *ssids[64]; int n_ssids;
    uint8_t     pmk_cli[32]; int have_pmk_cli;
    const char *in_path;
    const char *out_path;
    const char *out_dir;    /* --out-dir: write decrypted pcaps under here */
    int   only_decrypted;   /* -d */
    int   ip_only;          /* -I: emit only frames carrying IPv4/IPv6 */
    int   verbose;          /* -v */
    int   threads;          /* -j */
    int   use_store;
    const char *store_path;
    int   max_age_days;
    int   max_per_pair;
    int   dry_run;
    /* actions */
    int   act_keys, act_keys_csv, act_purge_unused, act_purge_all;
    int   act_purge_older_days; int act_purge_older;
    const char *act_forget;
    /* --crack */
    int   act_crack;
    int   no_patterns;              /* --no-patterns */
    const char *mask;               /* --mask */
    const char *cs[4];              /* -1.. -4 custom charsets */
    const char *wl[64];  int n_wl;  /* -W wordlist files/dirs */
    const char *rulefiles[32]; int n_rulefiles;  /* --rules */
    const char *pcaps[64]; int n_pcaps;           /* positional pcaps for --crack */
} opts_t;

static opts_t opt = {
    .threads = 0, .use_store = 1, .max_age_days = 90, .max_per_pair = 4,
    .act_purge_older_days = -1,
};

/* ================================================================== */
/* candidate PMK set (SSID -> PMK)                                    */
/* ================================================================== */
typedef struct { uint8_t ssid[32]; uint8_t ssid_len; uint8_t pmk[32]; uint8_t akm; int from_store; int pass_idx; } cand_t;
static cand_t cands[256]; static int n_cands;

static void add_cand_ssid(const uint8_t *ssid, int len)
{
    if (len <= 0 || len > 32) return;
    for (int i = 0; i < n_cands; i++)
        if (cands[i].ssid_len == len && memcmp(cands[i].ssid, ssid, len) == 0) return;
    if (n_cands >= 256) return;
    memcpy(cands[n_cands].ssid, ssid, len);
    cands[n_cands].ssid_len = (uint8_t)len;
    cands[n_cands].akm = WD_AKM_PSK;
    cands[n_cands].pass_idx = -1;
    n_cands++;
}

/* ================================================================== */
/* SSID map (BSSID -> SSID / ciphers)                                 */
/* ================================================================== */
typedef struct { uint8_t bssid[6]; uint8_t ssid[32]; uint8_t ssid_len;
                 uint8_t akm; uint8_t pairwise; uint8_t group; int sae; } netinfo_t;
static netinfo_t nets[512]; static int n_nets;

static netinfo_t *net_get(const uint8_t bssid[6])
{
    for (int i = 0; i < n_nets; i++) if (memcmp(nets[i].bssid, bssid, 6) == 0) return &nets[i];
    if (n_nets >= 512) return NULL;
    netinfo_t *n = &nets[n_nets++];
    memset(n, 0, sizeof(*n)); memcpy(n->bssid, bssid, 6);
    n->akm = WD_AKM_PSK; return n;
}

/* ================================================================== */
/* handshake collection                                               */
/* ================================================================== */
typedef struct {
    uint8_t bssid[6], sta[6];
    uint8_t anonce[32], snonce[32];
    int have_anonce, have_snonce;
    int akm, key_desc_ver;
    /* a MIC-bearing frame (M2 preferred, else M4), MIC already zeroed */
    uint8_t *mic_frame; size_t mic_len; uint8_t mic[16]; int have_mic;
    /* M3 key data (encrypted) for GTK extraction + its IV */
    uint8_t *m3_keydata; size_t m3_keydata_len; uint8_t m3_key_iv[16]; int have_m3;
    int m3_encrypted;
} hs_t;
static hs_t hss[1024]; static int n_hss;

/* Drop all handshakes, freeing their per-handshake buffers (so processing many
 * files in one run doesn't leak a frame/key-data copy per handshake per file). */
static void hss_reset(void)
{
    for (int i = 0; i < n_hss; i++) {
        free(hss[i].mic_frame); hss[i].mic_frame = NULL;
        free(hss[i].m3_keydata); hss[i].m3_keydata = NULL;
    }
    n_hss = 0;
}

static hs_t *hs_get(const uint8_t bssid[6], const uint8_t sta[6])
{
    for (int i = 0; i < n_hss; i++)
        if (memcmp(hss[i].bssid, bssid, 6) == 0 && memcmp(hss[i].sta, sta, 6) == 0) return &hss[i];
    if (n_hss >= 1024) return NULL;
    hs_t *h = &hss[n_hss++];
    memset(h, 0, sizeof(*h)); memcpy(h->bssid, bssid, 6); memcpy(h->sta, sta, 6);
    h->akm = WD_AKM_PSK; return h;
}

/* ================================================================== */
/* derived keys (used by the decrypt pass)                            */
/* ================================================================== */
typedef struct {
    uint8_t bssid[6], sta[6];
    uint8_t akm, cipher_hint;   /* cipher_hint 0 = unknown */
    uint8_t tk[32];             /* 16 CCMP, or TK+MIC keys for TKIP */
    uint8_t kck[16], kek[16];
    int verified;
    wd_ptk_rec *store_rec;      /* for decrypt-count writeback, or NULL */
} ukey_t;
static ukey_t ukeys[2048]; static int n_ukeys;

typedef struct {
    uint8_t bssid[6]; uint8_t idx; uint8_t cipher; uint8_t gtk[32]; uint8_t gtk_len;
    wd_gtk_rec *store_rec;
} gkey_t;
static gkey_t gkeys[2048]; static int n_gkeys;

static ukey_t *add_ukey(const uint8_t bssid[6], const uint8_t sta[6])
{
    if (n_ukeys >= 2048) return NULL;
    ukey_t *u = &ukeys[n_ukeys++]; memset(u, 0, sizeof(*u));
    memcpy(u->bssid, bssid, 6); memcpy(u->sta, sta, 6); return u;
}
static gkey_t *add_gkey(const uint8_t bssid[6], uint8_t idx)
{
    if (n_gkeys >= 2048) return NULL;
    gkey_t *g = &gkeys[n_gkeys++]; memset(g, 0, sizeof(*g));
    memcpy(g->bssid, bssid, 6); g->idx = idx; return g;
}

/* ================================================================== */
/* record view (one captured packet)                                  */
/* ================================================================== */
typedef struct {
    const uint8_t *pkt;   /* link-layer bytes (radiotap/raw) */
    uint32_t caplen;
    uint32_t origlen;
    uint64_t ts_sec, ts_frac;  /* frac in the capture's units */
    int linktype;
} rec_t;

/* ================================================================== */
/* capture reader (pcap + pcapng), mmap-backed                        */
/* ================================================================== */
typedef struct {
    const uint8_t *base; size_t size;
    int is_ng;
    int swapped;                 /* pcap: file endianness != host (we read explicitly anyway) */
    int nano;                    /* pcap timestamp precision: 0=us 1=ns */
    int linktype;                /* pcap global, or pcapng per-iface[0] */
    /* pcapng interface table */
    int ng_linktype[256]; uint8_t ng_tsresol_neg10[256]; int ng_nif;
    size_t data_off;             /* where records begin (pcap) */
} cap_t;

/* parse pcap/pcapng header; returns 0 ok */
static int cap_open(cap_t *c, const uint8_t *base, size_t size)
{
    memset(c, 0, sizeof(*c));
    c->base = base; c->size = size;
    if (size < 24) return -1;
    uint32_t m = rd32le(base);
    if (m == 0xa1b2c3d4 || m == 0xa1b23c4d) {            /* pcap, LE */
        c->nano = (m == 0xa1b23c4d);
        c->linktype = (int)rd32le(base + 20);
        c->data_off = 24; c->is_ng = 0; return 0;
    }
    if (m == 0xd4c3b2a1 || m == 0x4d3cb2a1) {            /* pcap, BE file */
        c->swapped = 1; c->nano = (m == 0x4d3cb2a1);
        c->linktype = (int)rd32be(base + 20);
        c->data_off = 24; c->is_ng = 0; return 0;
    }
    if (m == 0x0a0d0d0a) {                                /* pcapng SHB */
        c->is_ng = 1;
        /* byte-order magic at +8 */
        uint32_t bom = rd32le(base + 8);
        c->swapped = (bom != 0x1a2b3c4d);                /* we only support LE files well */
        return 0;
    }
    return -1;
}

/* pcap record iterator */
typedef struct { cap_t *c; size_t off; uint64_t recno; } iter_t;

static void iter_init(iter_t *it, cap_t *c, size_t off, uint64_t recno)
{ it->c = c; it->off = off; it->recno = recno; }

/* Decode one record at/after it->off into r. Returns 1 ok, 0 eof/err. */
static int iter_next(iter_t *it, rec_t *r);

/* pcap flavour */
static int pcap_next(iter_t *it, rec_t *r)
{
    cap_t *c = it->c;
    if (it->off + 16 > c->size) return 0;
    const uint8_t *p = c->base + it->off;
    uint32_t ts_sec, ts_frac, caplen, origlen;
    if (c->swapped) { ts_sec=rd32be(p); ts_frac=rd32be(p+4); caplen=rd32be(p+8); origlen=rd32be(p+12); }
    else           { ts_sec=rd32le(p); ts_frac=rd32le(p+4); caplen=rd32le(p+8); origlen=rd32le(p+12); }
    if (it->off + 16 + caplen > c->size) return 0;
    r->pkt = p + 16; r->caplen = caplen; r->origlen = origlen;
    r->ts_sec = ts_sec; r->ts_frac = ts_frac; r->linktype = c->linktype;
    it->off += 16 + caplen;
    it->recno++;
    return 1;
}

/* pcapng flavour: walk blocks, return next EPB/SPB */
static int pcapng_next(iter_t *it, rec_t *r)
{
    cap_t *c = it->c;
    while (it->off + 12 <= c->size) {
        const uint8_t *p = c->base + it->off;
        uint32_t btype = rd32le(p);
        uint32_t blen  = rd32le(p + 4);
        if (blen < 12 || it->off + blen > c->size) return 0;
        size_t cur = it->off;
        it->off += blen;               /* advance regardless */
        if (btype == 0x00000001) {      /* IDB */
            if (c->ng_nif < 256) {
                int lt = rd16le(p + 8);
                c->ng_linktype[c->ng_nif] = lt;
                c->ng_tsresol_neg10[c->ng_nif] = 6;     /* default 1us */
                /* scan options for if_tsresol (code 9) */
                size_t o = 16;
                while (cur + o + 4 <= cur + blen - 4) {
                    uint16_t ocode = rd16le(p + o);
                    uint16_t olen  = rd16le(p + o + 2);
                    if (ocode == 0) break;
                    if (ocode == 9 && olen >= 1) {
                        uint8_t v = p[o + 4];
                        if (!(v & 0x80)) c->ng_tsresol_neg10[c->ng_nif] = v;  /* 10^-v */
                    }
                    o += 4 + ((olen + 3) & ~3u);
                }
                c->ng_nif++;
            }
            continue;
        }
        if (btype == 0x00000006) {      /* EPB */
            uint32_t ifid = rd32le(p + 8);
            uint32_t tshi = rd32le(p + 12), tslo = rd32le(p + 16);
            uint32_t caplen = rd32le(p + 20);
            uint32_t origlen = rd32le(p + 24);
            if (28 + caplen > blen) continue;
            uint64_t ts = ((uint64_t)tshi << 32) | tslo;
            r->pkt = p + 28; r->caplen = caplen; r->origlen = origlen;
            int neg = (ifid < (uint32_t)c->ng_nif) ? c->ng_tsresol_neg10[ifid] : 6;
            /* normalise to the output: keep as-is, store resolution via nano flag below */
            r->ts_sec = (uint64_t)(ts / 1); /* placeholder, fixed by caller scaling */
            /* convert to sec + fractional (us or ns) using neg */
            uint64_t unit_per_sec = 1; for (int i=0;i<neg;i++) unit_per_sec *= 10;
            r->ts_sec = ts / unit_per_sec;
            uint64_t frac = ts % unit_per_sec;
            /* scale fractional to microseconds for output */
            if (neg >= 6) { uint64_t d=1; for(int i=0;i<neg-6;i++) d*=10; r->ts_frac = frac / (d?d:1); }
            else { uint64_t mlt=1; for(int i=0;i<6-neg;i++) mlt*=10; r->ts_frac = frac * mlt; }
            r->linktype = (ifid < (uint32_t)c->ng_nif) ? c->ng_linktype[ifid] : DLT_RADIOTAP;
            it->recno++;
            return 1;
        }
        if (btype == 0x00000003) {      /* SPB */
            uint32_t origlen = rd32le(p + 8);
            uint32_t caplen = blen - 12 - 4;
            if (12 + caplen > blen) continue;
            r->pkt = p + 12; r->caplen = caplen; r->origlen = origlen;
            r->ts_sec = 0; r->ts_frac = 0;
            r->linktype = (c->ng_nif > 0) ? c->ng_linktype[0] : DLT_RADIOTAP;
            it->recno++;
            return 1;
        }
        /* other blocks (SHB etc.): skip */
        if (btype == 0x0a0d0d0a && cur != 0) { /* new section: reset iface table */ }
    }
    return 0;
}

static int iter_next(iter_t *it, rec_t *r)
{ return it->c->is_ng ? pcapng_next(it, r) : pcap_next(it, r); }

/* ================================================================== */
/* management-frame SSID / RSN parsing                                */
/* ================================================================== */
static void handle_mgmt_ssid(const dot11_t *h, const uint8_t *f, uint32_t flen)
{
    /* subtype: 8 beacon, 5 probe resp, 0/2 assoc/reassoc req, 1/3 resp */
    const uint8_t *bssid = h->a3;
    netinfo_t *ni = net_get(bssid);
    if (!ni) return;
    int off = h->hdrlen;
    /* fixed fields before tagged params */
    if (h->subtype == 8 || h->subtype == 5) off += 12;   /* ts(8)+interval(2)+caps(2) */
    else if (h->subtype == 0) off += 4;                  /* caps(2)+listen(2) assoc req */
    else if (h->subtype == 2) off += 10;                 /* reassoc req: +current AP(6) */
    else if (h->subtype == 1 || h->subtype == 3) off += 6;
    else return;
    while ((uint32_t)off + 2 <= flen) {
        uint8_t id = f[off], ln = f[off + 1];
        if ((uint32_t)off + 2 + ln > flen) break;
        const uint8_t *data = f + off + 2;
        if (id == 0) {                                   /* SSID */
            if (ln <= 32 && ln > 0 && ni->ssid_len == 0) {
                memcpy(ni->ssid, data, ln); ni->ssid_len = ln;
            }
        } else if (id == 48) {                           /* RSN IE (WPA2) */
            rsn_info_t ri = { ni->akm, ni->pairwise, ni->group, ni->sae };
            dot11_parse_rsn(&ri, data, ln, 0);
            ni->akm = ri.akm; ni->pairwise = ri.pairwise; ni->group = ri.group; ni->sae = ri.sae;
        } else if (id == 221 && ln >= 4 && data[0]==0x00 && data[1]==0x50 &&
                   data[2]==0xf2 && data[3]==0x01) {     /* WPA1 vendor IE */
            rsn_info_t ri = { ni->akm, ni->pairwise, ni->group, ni->sae };
            dot11_parse_rsn(&ri, data + 4, ln - 4, 1);
            ni->akm = ri.akm; ni->pairwise = ri.pairwise; ni->group = ri.group; ni->sae = ri.sae;
        }
        off += 2 + ln;
    }
    if (ni->ssid_len) add_cand_ssid(ni->ssid, ni->ssid_len);
}

/* ================================================================== */
/* EAPOL handshake handling (collection phase)                        */
/* ================================================================== */
/* Decode an EAPOL-Key frame during collection, via the shared parser. */
static void handle_eapol(const dot11_t *h, const uint8_t *f, uint32_t flen)
{
    eapol_key_t ek;
    if (dot11_parse_eapol(f, h->hdrlen, flen, &ek) != 0 || !ek.pairwise) return;

    /* BSSID is the AP; for pairwise msgs ack=1 comes from AP */
    uint8_t bssid[6], sta[6];
    if (ek.ack) { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); }   /* AP->STA */
    else        { memcpy(bssid, h->a1, 6); memcpy(sta, h->a2, 6); }   /* STA->AP */

    hs_t *hs = hs_get(bssid, sta);
    if (!hs) return;
    hs->key_desc_ver = ek.ver;

    if (ek.ack && !ek.mic) {                             /* M1: ANonce */
        memcpy(hs->anonce, ek.nonce, 32); hs->have_anonce = 1;
    } else if (!ek.ack && ek.mic && !ek.install) {       /* M2 or M4 */
        if (ek.keydata_len > 0) { memcpy(hs->snonce, ek.nonce, 32); hs->have_snonce = 1; }
        if (!hs->have_mic) {                             /* prefer first MIC frame (M2) */
            if (!hs->mic_frame) hs->mic_frame = malloc(ek.eapol_len);
            memcpy(hs->mic_frame, ek.eapol, ek.eapol_len);
            hs->mic_len = ek.eapol_len;
            memcpy(hs->mic, ek.mic_field, 16);
            memset(hs->mic_frame + ek.mic_offset, 0, 16);  /* zero MIC for recompute */
            hs->have_mic = 1;
        }
    } else if (ek.ack && ek.mic && ek.install) {         /* M3: ANonce + enc GTK */
        memcpy(hs->anonce, ek.nonce, 32); hs->have_anonce = 1;
        if (ek.keydata_len > 0 && !hs->have_m3) {
            hs->m3_keydata = malloc(ek.keydata_len);
            memcpy(hs->m3_keydata, ek.keydata, ek.keydata_len);
            hs->m3_keydata_len = ek.keydata_len;
            memcpy(hs->m3_key_iv, ek.key_iv, 16);
            hs->m3_encrypted = ek.encrypted;
            hs->have_m3 = 1;
        }
    }
}

/* ================================================================== */
/* threading: decrypt pass                                            */
/* ================================================================== */
typedef struct {
    size_t off; uint64_t recno;   /* chunk start */
    size_t end_off;               /* chunk end (exclusive) */
    /* output */
    uint8_t *out; size_t out_len, out_cap;
    uint64_t *udec, *gdec;        /* per-key decrypt counts */
    uint8_t  *ucipher, *gcipher;  /* cipher (2/4) that actually worked per key */
    long n_dec_uni, n_dec_grp, n_fail, n_protected, n_total, n_pass, n_emit;
    int done;
} chunk_t;

static chunk_t *chunks; static int n_chunks;
static atomic_int chunk_cursor;
static int g_wave_hi;           /* workers stop at this chunk index (wave bound) */
static cap_t *g_cap;
static int g_out_linktype;

/* -o with several inputs: all decrypted frames go into one merged pcap. The
 * file is opened lazily on the first frame (so an all-miss run writes nothing),
 * with the linktype/precision of the first file that contributes; a later file
 * whose output linktype differs can't share one classic-pcap header, so its
 * frames are skipped (and reported). */
static FILE *g_merge_fp;
static int   g_merge_mode;          /* -o && g_njobs > 1 */
static int   g_merge_lt = -1;       /* linktype fixed by the first contributor */
static int   g_merge_open_failed;   /* fopen failed: stop trying */
static const char *g_merge_path;

/* per-file outcome, for the end-of-run summary */
typedef struct {
    const char *in, *out;
    long total, prot, dec, emit;
    int  verified, ok, contributed, skipped_merge;
} filestat_t;

/* append bytes to a chunk output buffer */
static void out_put(chunk_t *ck, const void *d, size_t n)
{
    if (ck->out_len + n > ck->out_cap) {
        size_t nc = ck->out_cap ? ck->out_cap * 2 : 65536;
        while (nc < ck->out_len + n) nc *= 2;
        ck->out = realloc(ck->out, nc); ck->out_cap = nc;
    }
    memcpy(ck->out + ck->out_len, d, n); ck->out_len += n;
}

/* write a classic-pcap record header + payload into the chunk buffer */
static void out_record(chunk_t *ck, const rec_t *r, const uint8_t *data, uint32_t len)
{
    uint8_t hdr[16];
    uint32_t sec = (uint32_t)r->ts_sec, frac = (uint32_t)r->ts_frac;
    memcpy(hdr + 0, &sec, 4); memcpy(hdr + 4, &frac, 4);
    memcpy(hdr + 8, &len, 4);
    uint32_t ol = len + (r->origlen > r->caplen ? (r->origlen - r->caplen) : 0);
    memcpy(hdr + 12, &ol, 4);
    out_put(ck, hdr, 16);
    out_put(ck, data, len);
}

/* try to decrypt one protected data MPDU. Returns plaintext length (payload
 * after the 802.11 header) or -1. On success writes payload to pout and sets
 * *key_u / *key_g for decrypt-count attribution. */
#define do_ccmp dot11_ccmp_decrypt
#define do_tkip dot11_tkip_decrypt
#define frame_bssid_sta dot11_bssid_sta

static int decrypt_mpdu(const dot11_t *h, const uint8_t *mpdu, uint32_t mlen,
                        uint8_t *pout, chunk_t *ck, int *ukey_i, int *gkey_i,
                        uint8_t *last_u, uint8_t *last_c)
{
    *ukey_i = -1; *gkey_i = -1;
    const uint8_t *ch = mpdu + h->hdrlen;
    if ((uint32_t)h->hdrlen + 8 > mlen) return -1;
    if (!(ch[3] & 0x20)) return -1;                      /* ExtIV must be set */
    uint8_t keyid = ch[3] >> 6;
    int group = h->a1[0] & 0x01;

    (void)last_u;
    if (!group) {
        uint8_t bssid[6], sta[6]; frame_bssid_sta(h, bssid, sta);
        for (int i = 0; i < n_ukeys; i++) {
            ukey_t *u = &ukeys[i];
            if (memcmp(u->bssid, bssid, 6) || memcmp(u->sta, sta, 6)) continue;
            int plen;
            /* try the cipher that last worked for this thread first */
            if (*last_c == 2) {
                plen = do_tkip(u->tk, h, mpdu, mlen, pout);
                if (plen >= 0) { *ukey_i=i; ck->udec[i]++; ck->ucipher[i]=2; return plen; }
            }
            plen = do_ccmp(u->tk, h, mpdu, mlen, pout);
            if (plen >= 0) { *ukey_i=i; *last_c=4; ck->udec[i]++; ck->ucipher[i]=4; return plen; }
            plen = do_tkip(u->tk, h, mpdu, mlen, pout);
            if (plen >= 0) { *ukey_i=i; *last_c=2; ck->udec[i]++; ck->ucipher[i]=2; return plen; }
        }
        return -1;
    } else {
        uint8_t bssid[6]; memcpy(bssid, h->a2, 6);
        for (int i = 0; i < n_gkeys; i++) {
            gkey_t *g = &gkeys[i];
            if (memcmp(g->bssid, bssid, 6) || g->idx != keyid) continue;
            int plen = do_ccmp(g->gtk, h, mpdu, mlen, pout);
            if (plen >= 0) { *gkey_i=i; ck->gdec[i]++; ck->gcipher[i]=4; return plen; }
            plen = do_tkip(g->gtk, h, mpdu, mlen, pout);
            if (plen >= 0) { *gkey_i=i; ck->gdec[i]++; ck->gcipher[i]=2; return plen; }
        }
        return -1;
    }
}

#define payload_is_ip dot11_payload_is_ip

/* process one record into the chunk output */
static void process_record(chunk_t *ck, const rec_t *r)
{
    ck->n_total++;
    int fcs, flags_off;
    int l2 = dot11_l2_offset(r->linktype, r->pkt, r->caplen, &fcs, &flags_off);

    static __thread uint8_t pbuf[65536];
    static __thread uint8_t fbuf[70000];
    static __thread uint8_t lastu = 0, lastc = 0;

    const uint8_t *out_data = r->pkt;   /* bytes to emit (default: verbatim)   */
    uint32_t out_len = r->caplen;
    int decrypted = 0, is_ip = 0;

    dot11_t h;
    int parsed = 0;
    const uint8_t *mpdu = NULL; uint32_t mlen = 0;
    if (l2 >= 0 && (uint32_t)l2 <= r->caplen) {
        mpdu = r->pkt + l2; mlen = r->caplen - l2;
        if (fcs && mlen >= 4) mlen -= 4;                 /* drop trailing FCS */
        if (mlen >= 24 && dot11_parse(mpdu, mlen, &h) == 0) parsed = 1;
    }

    if (parsed && h.type == 2 && h.protected_) {
        ck->n_protected++;
        int uk, gk;
        int plen = decrypt_mpdu(&h, mpdu, mlen, pbuf, ck, &uk, &gk, &lastu, &lastc);
        if (plen >= 0) {
            decrypted = 1;
            if (uk >= 0) ck->n_dec_uni++; else ck->n_dec_grp++;
            is_ip = payload_is_ip(pbuf, (uint32_t)plen);
            /* rewrite: [l2 hdr | 802.11 hdr, Protected cleared | plaintext] */
            uint32_t pos = 0;
            memcpy(fbuf, r->pkt, l2); pos = l2;
            /* FCS was stripped from the MPDU, so clear the link header's
             * FCS-present flag (radiotap or PPI); else a dissector eats 4
             * payload bytes as a phantom FCS and mangles IP/TCP lengths. */
            dot11_clear_fcs_flag(r->linktype, fbuf, l2);
            (void)flags_off;
            memcpy(fbuf + pos, mpdu, h.hdrlen); fbuf[pos + 1] &= ~0x40; pos += h.hdrlen;
            memcpy(fbuf + pos, pbuf, plen); pos += plen;
            out_data = fbuf; out_len = pos;
        } else {
            ck->n_fail++;
        }
    } else if (parsed && h.type == 2 && !h.protected_) {
        if ((uint32_t)h.hdrlen <= mlen)
            is_ip = payload_is_ip(mpdu + h.hdrlen, mlen - h.hdrlen);
        ck->n_pass++;
    } else {
        ck->n_pass++;                                    /* mgmt / control / non-802.11 */
    }

    /* emission filters */
    if (opt.only_decrypted && !decrypted) return;
    if (opt.ip_only && !is_ip) return;

    ck->n_emit++;
    out_record(ck, r, out_data, out_len);
}

static void *worker(void *arg)
{
    (void)arg;
    for (;;) {
        int ci = atomic_fetch_add(&chunk_cursor, 1);
        if (ci >= g_wave_hi) break;
        chunk_t *ck = &chunks[ci];
        iter_t it; iter_init(&it, g_cap, ck->off, ck->recno);
        rec_t r;
        while (it.off < ck->end_off && iter_next(&it, &r))
            process_record(ck, &r);
        ck->done = 1;
    }
    wd_crypto_thread_cleanup();     /* free this thread's cipher ctx (no per-file leak) */
    return NULL;
}

/* ================================================================== */
/* reporting helpers                                                  */
/* ================================================================== */
static void macfmt(const uint8_t m[6], char *o){sprintf(o,"%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);}
static void ssidfmt(const uint8_t *s, int l, char *o){int j=0;for(int i=0;i<l&&j<96;i++)o[j++]=(s[i]>=32&&s[i]<127)?s[i]:'.';o[j]=0;}

/* ================================================================== */
/* main pipeline                                                      */
/* ================================================================== */
static wd_store store;

/* compute PMK for one candidate (used by the PBKDF2 thread pool) */
typedef struct { int i; } pbk_job;
static atomic_int pbk_cursor;
static void *pbk_worker(void *arg)
{
    (void)arg;
    for (;;) {
        int i = atomic_fetch_add(&pbk_cursor, 1);
        if (i >= n_cands) break;
        if (cands[i].from_store || cands[i].pass_idx < 0) continue;
        wd_pbkdf2_pmk(opt.passphrases[cands[i].pass_idx], cands[i].ssid, cands[i].ssid_len, cands[i].pmk);
    }
    return NULL;
}

static int run_decrypt_one(const char *in_path, const char *out_path, filestat_t *fs);
static int run_crack(void);
static void crack_augment_candidates(void);

int main(int argc, char **argv);

/* ---- CLI parsing ---- */
static void usage(FILE *o)
{
    fprintf(o,
"wifi-decrypt - decrypt WPA/WPA2-PSK captures with a known passphrase\n"
"\n"
"Usage: wifi-decrypt [options] <input.pcap|pcapng|dir> [more...]\n"
"       wifi-decrypt --keys [--store PATH]        (list stored keys, no input)\n"
"       wifi-decrypt --crack [crack-opts] [pcap/dir...]  (recover passphrases)\n"
"\n"
"Inputs may be files or directories; directories are scanned recursively for\n"
"capture files, detected by content (pcap/pcapng magic), regardless of name.\n"
"\n"
"Key options:\n"
"  -p, --pass PHRASE     WiFi passphrase (repeatable; all are tried). SSID is\n"
"                        auto-detected from the capture\n"
"      --url-decode      percent-decode -p values and wordlist entries, so e.g.\n"
"                        -p 'spud3%%20' means the passphrase \"spud3 \"\n"
"  -s, --ssid SSID       add/restrict a candidate SSID (repeatable)\n"
"  -k, --pmk HEX         use a raw 32-byte PMK (64 hex chars) instead of -p\n"
"  -o, --out FILE        output pcap (default <input>.dec.pcap); with several\n"
"                        inputs, merges all decrypted frames into this one file\n"
"  -O, --out-dir DIR     write outputs under DIR, mirroring the input tree\n"
"                        (<DIR>/<relative-path>.dec.pcap); use for many inputs\n"
"  -d, --only-decrypted  write only frames that were decrypted\n"
"  -I, --ip-only         write only frames carrying IPv4/IPv6 (drop management,\n"
"                        control, ARP, EAPOL and other non-IP frames)\n"
"  -j, --threads N       worker threads (default: all cores)\n"
"  -v, --verbose         per-network / per-station detail\n"
"\n"
"Key store (reused across runs for opportunistic decryption):\n"
"      --store PATH      key store file (default ~/.wifi-decrypt/keystore)\n"
"      --no-store        do not read or write the key store\n"
"      --keys[=csv]      print stored keys sorted by decrypt count, then exit\n"
"      --max-age DAYS    expire unused session keys older than DAYS (default 90)\n"
"      --max-per-pair N  keep at most N PTKs per station (default 4)\n"
"      --purge-unused    drop keys that have never decrypted anything\n"
"      --purge-older D   drop keys unused for D days (PMKs included)\n"
"      --forget X        drop entries matching an SSID, BSSID or STA MAC\n"
"      --purge-all       delete the key store\n"
"      --dry-run         report purges without modifying the store\n"
"\n"
"Crack (--crack): attack handshakes harvested in the store (by wifi-collector)\n"
"plus any handshakes in the pcaps you list. Candidates are tried in this order:\n"
"stored PMKs, built-in patterns, wordlists, rule-mangled wordlists, then a mask.\n"
"Recovered PMKs/PTKs are written to the store; solved handshakes are retired.\n"
"      -W, --wordlists P wordlist file or directory of files (repeatable)\n"
"      --rules FILE      hashcat-style rule file, applied to each word (repeatable)\n"
"      --mask MASK       brute force: ?l ?u ?d ?s ?a ?b and ?1..?4, e.g.\n"
"                        --mask '?u?l?l?l?l?d?d?d?d'\n"
"      -1/-2/-3/-4 SET   custom charset for ?1../?4 (e.g. -1 '?l?d')\n"
"      --no-patterns     skip the built-in common-passphrase list\n"
"\n"
"Not supported (passphrase alone cannot decrypt): WPA3-SAE, WPA-Enterprise,\n"
"802.11w management-frame protection, GCMP. A stored PTK decrypts a later\n"
"capture only if the station did not re-run the handshake; after a reconnect a\n"
"new handshake must be captured, but then only the stored PMK is needed.\n");
}

static int hexparse(const char *s, uint8_t *out, int n)
{
    if ((int)strlen(s) != n * 2) return -1;
    for (int i = 0; i < n; i++) {
        unsigned v; if (sscanf(s + 2*i, "%2x", &v) != 1) return -1; out[i]=(uint8_t)v;
    }
    return 0;
}

/* ================================================================== */
/* input discovery: recurse directories, detect captures by magic     */
/* ================================================================== */
typedef struct { char *in; char *out; } decjob_t;
static decjob_t *g_jobs; static int g_njobs, g_capjobs;

static void add_decjob(const char *in, const char *out)
{
    if (g_njobs >= g_capjobs) {
        g_capjobs = g_capjobs ? g_capjobs * 2 : 16;
        g_jobs = realloc(g_jobs, sizeof(*g_jobs) * g_capjobs);
    }
    g_jobs[g_njobs].in = strdup(in);
    g_jobs[g_njobs].out = strdup(out);
    g_njobs++;
}

/* True if the file begins with a pcap or pcapng magic number (any byte order).
 * Detection is by content, so extension doesn't matter (.cap/.pcap/.pcapng/…). */
static int is_capture_file(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint8_t m[4]; ssize_t n = read(fd, m, 4);
    close(fd);
    if (n < 4) return 0;
    uint32_t v = (uint32_t)m[0] | (m[1] << 8) | (m[2] << 16) | ((uint32_t)m[3] << 24);
    return v == 0xa1b2c3d4u || v == 0xa1b23c4du ||   /* pcap  LE (us / ns) */
           v == 0xd4c3b2a1u || v == 0x4d3cb2a1u ||   /* pcap  BE (us / ns) */
           v == 0x0a0d0d0au;                         /* pcapng SHB         */
}

/* mkdir -p the directory portion of a file path. Returns 0 on success. */
static int mkparents(const char *file)
{
    char tmp[4200];
    snprintf(tmp, sizeof(tmp), "%s", file);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return 0;            /* no dir / root only */
    *slash = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; if (mkdir(tmp, 0755) && errno != EEXIST) return -1; *p = '/'; }
    }
    if (mkdir(tmp, 0755) && errno != EEXIST) return -1;
    return 0;
}

/* Output path for an input file: mirror the tree under --out-dir, else -o (for
 * a single file), else alongside the input as <input>.dec.pcap. `relroot` is
 * the scanned directory the file was found under (NULL for an explicit file). */
static void decjob_out(const char *in, const char *relroot, char *out, size_t outsz)
{
    if (opt.out_dir) {
        if (relroot) {
            const char *rel = in + strlen(relroot);
            while (*rel == '/') rel++;
            snprintf(out, outsz, "%s/%s.dec.pcap", opt.out_dir, rel);
        } else {
            const char *b = strrchr(in, '/'); b = b ? b + 1 : in;
            snprintf(out, outsz, "%s/%s.dec.pcap", opt.out_dir, b);
        }
    } else if (opt.out_path) {
        snprintf(out, outsz, "%s", opt.out_path);
    } else {
        snprintf(out, outsz, "%s.dec.pcap", in);
    }
}

/* Recurse `dir`, adding every capture file (by magic) as a job. Symlinks are
 * not followed (lstat), so directory cycles can't trap the walk. */
static void scan_dir(const char *root, const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) { fprintf(stderr, "cannot open dir %s: %s\n", dir, strerror(errno)); return; }
    struct dirent *de;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[4200];
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        struct stat stt;
        if (lstat(p, &stt) != 0) continue;
        if (S_ISDIR(stt.st_mode)) { scan_dir(root, p); continue; }
        if (!S_ISREG(stt.st_mode)) continue;
        /* never reprocess our own output: skip *.dec.pcap during a walk */
        size_t nlen = strlen(de->d_name);
        if (nlen >= 9 && !strcmp(de->d_name + nlen - 9, ".dec.pcap")) continue;
        if (!is_capture_file(p)) continue;
        char out[4200]; decjob_out(p, root, out, sizeof(out));
        add_decjob(p, out);
    }
    closedir(d);
}

static int decjob_cmp(const void *a, const void *b)
{ return strcmp(((const decjob_t *)a)->in, ((const decjob_t *)b)->in); }

/* Expand the positional inputs into decode jobs: directories are walked
 * recursively for capture files; plain files are taken as given. */
static void build_jobs(void)
{
    for (int i = 0; i < opt.n_pcaps; i++) {
        const char *in = opt.pcaps[i];
        struct stat stt;
        if (stat(in, &stt) != 0) { fprintf(stderr, "cannot stat %s: %s\n", in, strerror(errno)); continue; }
        if (S_ISDIR(stt.st_mode)) {
            char root[4096]; snprintf(root, sizeof(root), "%s", in);
            size_t L = strlen(root); while (L > 1 && root[L-1] == '/') root[--L] = 0;
            scan_dir(root, root);
        } else {
            char out[4200]; decjob_out(in, NULL, out, sizeof(out));
            add_decjob(in, out);
        }
    }
    if (g_njobs > 1) qsort(g_jobs, g_njobs, sizeof(*g_jobs), decjob_cmp);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        #define NEXT() (++i < argc ? argv[i] : (fprintf(stderr,"missing arg for %s\n",a),exit(2),(char*)0))
        if (!strcmp(a,"-p")||!strcmp(a,"--pass")) { const char *v=NEXT(); if(opt.n_pass<32) opt.passphrases[opt.n_pass++]=v; }
        else if (!strcmp(a,"--url-decode")||!strcmp(a,"--urldec")) opt.url_decode=1;
        else if (!strcmp(a,"-s")||!strcmp(a,"--ssid")) { if(opt.n_ssids<64) opt.ssids[opt.n_ssids++]=NEXT(); }
        else if (!strcmp(a,"-k")||!strcmp(a,"--pmk")) { if(hexparse(NEXT(),opt.pmk_cli,32)){fprintf(stderr,"bad PMK hex\n");return 2;} opt.have_pmk_cli=1; }
        else if (!strcmp(a,"-o")||!strcmp(a,"--out")) opt.out_path = NEXT();
        else if (!strcmp(a,"-O")||!strcmp(a,"--out-dir")) opt.out_dir = NEXT();
        else if (!strcmp(a,"-d")||!strcmp(a,"--only-decrypted")) opt.only_decrypted=1;
        else if (!strcmp(a,"-I")||!strcmp(a,"--ip-only")) opt.ip_only=1;
        else if (!strcmp(a,"-j")||!strcmp(a,"--threads")) opt.threads=atoi(NEXT());
        else if (a[0]=='-'&&a[1]=='j'&&a[2]) opt.threads=atoi(a+2);   /* -jN */
        else if (!strcmp(a,"-v")||!strcmp(a,"--verbose")) opt.verbose=1;
        else if (!strcmp(a,"--store")) opt.store_path=NEXT();
        else if (!strcmp(a,"--no-store")) opt.use_store=0;
        else if (!strcmp(a,"--keys")) opt.act_keys=1;
        else if (!strcmp(a,"--keys=csv")) { opt.act_keys=1; opt.act_keys_csv=1; }
        else if (!strcmp(a,"--max-age")) opt.max_age_days=atoi(NEXT());
        else if (!strcmp(a,"--max-per-pair")) opt.max_per_pair=atoi(NEXT());
        else if (!strcmp(a,"--purge-unused")) opt.act_purge_unused=1;
        else if (!strcmp(a,"--purge-older")) { opt.act_purge_older=1; opt.act_purge_older_days=atoi(NEXT()); }
        else if (!strcmp(a,"--forget")) opt.act_forget=NEXT();
        else if (!strcmp(a,"--purge-all")) opt.act_purge_all=1;
        else if (!strcmp(a,"--dry-run")) opt.dry_run=1;
        else if (!strcmp(a,"--crack")) opt.act_crack=1;
        else if (!strcmp(a,"-W")||!strcmp(a,"--wordlists")) { if(opt.n_wl<64) opt.wl[opt.n_wl++]=NEXT(); }
        else if (!strcmp(a,"--rules")) { if(opt.n_rulefiles<32) opt.rulefiles[opt.n_rulefiles++]=NEXT(); }
        else if (!strcmp(a,"--mask")) opt.mask=NEXT();
        else if (!strcmp(a,"--no-patterns")) opt.no_patterns=1;
        else if (!strcmp(a,"-1")) opt.cs[0]=NEXT();
        else if (!strcmp(a,"-2")) opt.cs[1]=NEXT();
        else if (!strcmp(a,"-3")) opt.cs[2]=NEXT();
        else if (!strcmp(a,"-4")) opt.cs[3]=NEXT();
        else if (!strcmp(a,"-h")||!strcmp(a,"--help")) { usage(stdout); return 0; }
        else if (a[0]=='-') { fprintf(stderr,"unknown option %s\n",a); return 2; }
        else { opt.in_path = a; if(opt.n_pcaps<64) opt.pcaps[opt.n_pcaps++]=a; }
        #undef NEXT
    }

    if (opt.threads <= 0) { long n = sysconf(_SC_NPROCESSORS_ONLN); opt.threads = n > 0 ? (int)n : 1; }

    /* percent-decode -p values if asked (so e.g. 'spud3%20' means 'spud3 ') */
    if (opt.url_decode) {
        static char decbuf[32][128];
        for (int i = 0; i < opt.n_pass; i++) {
            if (wd_url_decode(opt.passphrases[i], decbuf[i], sizeof(decbuf[i])) >= 0)
                opt.passphrases[i] = decbuf[i];
        }
    }

    wd_store_init(&store, opt.store_path, opt.use_store);
    wd_store_load(&store);

    /* store-only actions */
    if (opt.act_purge_all) {
        if (!opt.dry_run && opt.use_store) { unlink(store.path); }
        fprintf(stderr, "key store %s\n", opt.dry_run ? "would be deleted" : "deleted");
        wd_store_free(&store); return 0;
    }
    int did_action = 0;
    if (opt.act_forget) { uint32_t r = wd_store_forget(&store, opt.act_forget);
        fprintf(stderr, "forget %s: %u record(s)%s\n", opt.act_forget, r, opt.dry_run?" (dry-run)":""); did_action=1; }
    if (opt.act_purge_unused) { uint32_t r = wd_store_purge_unused(&store);
        fprintf(stderr, "purge-unused: %u record(s)%s\n", r, opt.dry_run?" (dry-run)":""); did_action=1; }
    if (opt.act_purge_older) { uint32_t r = wd_store_purge_older(&store, opt.act_purge_older_days);
        fprintf(stderr, "purge-older %d: %u record(s)%s\n", opt.act_purge_older_days, r, opt.dry_run?" (dry-run)":""); did_action=1; }

    if (opt.act_keys) {
        wd_store_print(&store, opt.act_keys_csv);
        if (did_action) wd_store_save(&store, opt.dry_run);
        wd_store_free(&store); return 0;
    }
    if (opt.out_path && opt.out_dir) {
        fprintf(stderr, "use either -o or --out-dir, not both\n");
        wd_store_free(&store); return 2;
    }
    build_jobs();                       /* expand dirs → capture files (by magic) */

    if (opt.act_crack) {
        int rc = run_crack();
        if (did_action) { /* purge flags already applied above */ }
        wd_store_cleanup(&store, opt.max_age_days, opt.max_per_pair);
        wd_store_save(&store, opt.dry_run);
        wd_store_free(&store);
        return rc;
    }

    if (did_action && !opt.in_path) {
        wd_store_save(&store, opt.dry_run); wd_store_free(&store); return 0;
    }

    if (!opt.in_path) { usage(stderr); return 2; }
    int can_crack = !opt.no_patterns || opt.n_wl > 0 || opt.mask || opt.n_rulefiles > 0;
    if (opt.n_pass == 0 && !opt.have_pmk_cli && store.n_pmk == 0 && !can_crack) {
        fprintf(stderr, "wifi-decrypt: no passphrase (-p), PMK (-k), stored keys, or crack source\n"
                        "(wordlist -W / --mask / built-in patterns) available\n");
        wd_store_free(&store); return 2;
    }
    if (g_njobs == 0) { fprintf(stderr, "no capture files found in the given input(s)\n"); wd_store_free(&store); return 1; }

    /* -o with several inputs: merge every decrypted frame into one pcap. A
     * single input with -o keeps the simple per-file path. */
    g_merge_mode = (opt.out_path && g_njobs > 1);

    filestat_t *fss = calloc(g_njobs, sizeof(*fss));
    int rc = 0, n_ok = 0;
    for (int i = 0; i < g_njobs; i++) {
        if (g_njobs > 1) fprintf(stderr, "\n[%d/%d] %s\n", i + 1, g_njobs, g_jobs[i].in);
        if (run_decrypt_one(g_jobs[i].in, g_jobs[i].out, &fss[i]) == 0) n_ok++; else rc = 1;
    }
    if (g_merge_fp) { fclose(g_merge_fp); g_merge_fp = NULL; }

    /* store maintenance + save once, after all files */
    wd_store_cleanup(&store, opt.max_age_days, opt.max_per_pair);
    wd_store_save(&store, opt.dry_run);
    if (store.enabled)
        fprintf(stderr, "store: %u PMK, %u PTK, %u GTK (+%u new, %u expired)\n",
                store.n_pmk, store.n_ptk, store.n_gtk,
                store.added_pmk + store.added_ptk + store.added_gtk, store.expired);

    /* ---------- end-of-run summary (multi-file) ---------- */
    if (g_njobs > 1) {
        long t_dec = 0, t_prot = 0, t_frames = 0; int n_skipped = 0;
        fprintf(stderr, "\n================== summary: %d files ==================\n", g_njobs);
        for (int i = 0; i < g_njobs; i++) {
            filestat_t *f = &fss[i];
            t_dec += f->dec; t_prot += f->prot; t_frames += f->total;
            const char *tag = "";
            if (f->skipped_merge) { tag = "  SKIPPED (link type differs)"; n_skipped++; }
            else if (f->dec == 0 && f->verified == 0) tag = "  (no verified handshake)";
            else if (f->dec == 0)                     tag = "  (verified, but no frames decrypted)";
            fprintf(stderr, "  dec=%-7ld prot=%-7ld  %s%s\n", f->dec, f->prot, f->in, tag);
        }
        fprintf(stderr, "  ----------------------------------------------------\n");
        fprintf(stderr, "  files: %d of %d decrypted traffic\n", n_ok, g_njobs);
        if (n_skipped)
            fprintf(stderr, "  %d file(s) skipped in merged output (mixed link types; use --out-dir)\n", n_skipped);
        fprintf(stderr, "  totals: %ld decrypted, %ld protected, %ld frames\n", t_dec, t_prot, t_frames);
        if (g_merge_mode) {
            if (g_merge_path) fprintf(stderr, "  merged output: %s\n", g_merge_path);
            else              fprintf(stderr, "  merged output: (nothing decrypted - no file written)\n");
        }
    }

    free(fss);
    wd_store_free(&store);
    return rc;
}

/* collect SSIDs + handshakes (sequential), derive keys, then decrypt (parallel).
 * Processes one input file to one output path; callers may invoke it repeatedly
 * (per file in a directory). Store cleanup/save is done once by the caller. */
static int run_decrypt_one(const char *in_path, const char *out_path, filestat_t *fs)
{
    int fd = open(in_path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "cannot open %s: %s\n", in_path, strerror(errno)); return 1; }
    struct stat st; fstat(fd, &st);
    if (st.st_size <= 0) { fprintf(stderr, "%s: empty file\n", in_path); close(fd); return 1; }
    uint8_t *base = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) { fprintf(stderr, "%s: mmap failed\n", in_path); return 1; }

    static cap_t cap; g_cap = &cap;
    if (cap_open(&cap, base, st.st_size) != 0) {
        fprintf(stderr, "%s: unrecognised capture format (not pcap/pcapng)\n", in_path);
        munmap(base, st.st_size); return 1;
    }

    /* fresh per-file accumulators (PMKs persist across files via the store) */
    n_nets = 0; n_cands = 0; n_ukeys = 0; n_gkeys = 0; hss_reset();

    /* explicit SSID candidates */
    for (int i = 0; i < opt.n_ssids; i++)
        add_cand_ssid((const uint8_t *)opt.ssids[i], (int)strlen(opt.ssids[i]));

    /* ---------- Pass 1: scan headers, collect SSIDs + handshakes ---------- */
    size_t start_off = cap.is_ng ? 0 : cap.data_off;
    iter_t it; iter_init(&it, &cap, start_off, 0);
    rec_t r;
    long total = 0, n_eapol = 0;

    /* chunk boundaries for the decrypt pass */
    const size_t CHUNK = 4u * 1024 * 1024;
    size_t cap_chunks = 64; chunks = malloc(sizeof(chunk_t) * cap_chunks);
    n_chunks = 0;
    size_t last_boundary = it.off;
    memset(&chunks[0], 0, sizeof(chunk_t));
    chunks[0].off = it.off; chunks[0].recno = 0; n_chunks = 1;

    while (iter_next(&it, &r)) {
        total++;
        int fcs, fo;
        int l2 = dot11_l2_offset(r.linktype, r.pkt, r.caplen, &fcs, &fo);
        if (l2 >= 0 && (uint32_t)l2 <= r.caplen) {
            const uint8_t *mpdu = r.pkt + l2;
            uint32_t mlen = r.caplen - l2;
            if (fcs && mlen >= 4) mlen -= 4;
            dot11_t h;
            if (mlen >= 24 && dot11_parse(mpdu, mlen, &h) == 0) {
                if (h.type == 0 && (h.subtype==8||h.subtype==5||h.subtype==0||h.subtype==2))
                    handle_mgmt_ssid(&h, mpdu, mlen);
                else if (h.type == 2) {
                    uint32_t el;
                    if (dot11_find_eapol(mpdu, h.hdrlen, mlen, &el)) { handle_eapol(&h, mpdu, mlen); n_eapol++; }
                }
            }
        }
        /* new chunk boundary */
        if (it.off - last_boundary >= CHUNK) {
            chunks[n_chunks - 1].end_off = it.off;
            if ((size_t)n_chunks >= cap_chunks) { cap_chunks *= 2; chunks = realloc(chunks, sizeof(chunk_t)*cap_chunks); }
            memset(&chunks[n_chunks], 0, sizeof(chunk_t));
            chunks[n_chunks].off = it.off; chunks[n_chunks].recno = it.recno;
            n_chunks++;
            last_boundary = it.off;
        }
    }
    chunks[n_chunks - 1].end_off = it.off;

    /* ---------- candidate PMKs ---------- */
    /* seed from stored PMKs (lets us decrypt without -p) */
    for (uint32_t i = 0; i < store.n_pmk && n_cands < 256; i++) {
        int dup = 0;
        for (int j = 0; j < n_cands; j++)
            if (cands[j].ssid_len==store.pmk[i].ssid_len && !memcmp(cands[j].ssid,store.pmk[i].ssid,store.pmk[i].ssid_len)) { dup=1; break; }
        if (dup) continue;
        memcpy(cands[n_cands].ssid, store.pmk[i].ssid, store.pmk[i].ssid_len);
        cands[n_cands].ssid_len = store.pmk[i].ssid_len;
        memcpy(cands[n_cands].pmk, store.pmk[i].pmk, 32);
        cands[n_cands].akm = store.pmk[i].akm;
        cands[n_cands].from_store = 1;
        cands[n_cands].pass_idx = -1;
        n_cands++;
    }
    /* mark candidates already present in store (skip PBKDF2) */
    for (int i = 0; i < n_cands; i++) {
        if (cands[i].from_store) continue;
        wd_pmk_rec *pr = wd_store_find_pmk(&store, cands[i].ssid, cands[i].ssid_len);
        if (pr) { memcpy(cands[i].pmk, pr->pmk, 32); cands[i].from_store = 1; }
    }

    if (opt.have_pmk_cli) {
        /* apply the raw PMK to every candidate SSID (and as a wildcard) */
        for (int i = 0; i < n_cands; i++) if (!cands[i].from_store) { memcpy(cands[i].pmk, opt.pmk_cli, 32); cands[i].from_store = 1; cands[i].pass_idx = -1; }
        if (n_cands == 0) { /* no SSID seen; cannot bind PMK to SSID, but keep for MIC trial */
            memcpy(cands[0].pmk, opt.pmk_cli, 32); cands[0].ssid_len = 0; cands[0].from_store = 1; cands[0].pass_idx = -1; n_cands = 1;
        }
    }

    /* expand the passphrase candidates: one (SSID x passphrase) entry each, so
     * several -p values are all tried against every SSID. */
    if (opt.n_pass > 0) {
        int orig = n_cands;
        for (int i = 0; i < orig; i++) {
            if (cands[i].from_store) continue;        /* already has a PMK */
            cands[i].pass_idx = 0;                    /* first -p fills this slot */
            for (int p = 1; p < opt.n_pass && n_cands < 256; p++) {
                cands[n_cands] = cands[i];
                cands[n_cands].pass_idx = p;
                cands[n_cands].from_store = 0;
                n_cands++;
            }
        }
        atomic_store(&pbk_cursor, 0);
        int nt = opt.threads < n_cands ? opt.threads : n_cands;
        if (nt < 1) nt = 1;
        pthread_t th[64]; if (nt > 64) nt = 64;
        for (int i = 0; i < nt; i++) pthread_create(&th[i], NULL, pbk_worker, NULL);
        for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
    }
    /* PMKs are recorded in the store only when a handshake verifies them
     * (below), so wrong -p guesses never pollute the store. */

    /* ---------- attempt all passwords (patterns/wordlists/rules/mask) ----------
     * Recover PMKs for handshakes the supplied keys don't already cover, then
     * fold them into the candidate set. Use --crack for store-only cracking. */
    crack_augment_candidates();

    /* ---------- derive session keys from handshakes ---------- */
    int matched_ssid = 0, hs_complete = 0, hs_verified = 0, saw_sae = 0;
    for (int i = 0; i < n_nets; i++) if (nets[i].sae) saw_sae = 1;

    /* which (SSID, source) pairs a handshake actually confirmed, deduped by SSID,
     * so a correct -p / -k / stored PMK gets explicit feedback in the report. */
    char vmatch_ssid[32][40]; int vmatch_passidx[32], vmatch_store[32], n_vmatch = 0;

    for (int i = 0; i < n_hss; i++) {
        hs_t *hs = &hss[i];
        if (!hs->have_anonce || !hs->have_snonce || !hs->have_mic) continue;
        hs_complete++;

        /* candidate PMKs: prefer the SSID mapped to this BSSID */
        netinfo_t *ni = NULL;
        for (int j = 0; j < n_nets; j++) if (!memcmp(nets[j].bssid, hs->bssid, 6)) { ni = &nets[j]; break; }

        int found = -1;
        uint8_t ptk[64];
        for (int c = 0; c < n_cands; c++) {
            /* if we know this BSSID's SSID, only try that candidate */
            if (ni && ni->ssid_len && !(cands[c].ssid_len==ni->ssid_len && !memcmp(cands[c].ssid,ni->ssid,ni->ssid_len)))
                continue;
            int akm = cands[c].akm ? cands[c].akm : WD_AKM_PSK;
            wd_derive_ptk(cands[c].pmk, akm, hs->bssid, hs->sta, hs->anonce, hs->snonce, ptk, 64);
            uint8_t mic[16];
            wd_eapol_mic(hs->key_desc_ver, ptk, hs->mic_frame, hs->mic_len, mic);
            if (memcmp(mic, hs->mic, hs->key_desc_ver==WD_KDV_V1_MD5?16:16) == 0) { found = c; break; }
        }
        if (found < 0) continue;
        hs_verified++;
        matched_ssid = 1; (void)matched_ssid;

        /* record the confirmed (SSID, source) for a clear report line */
        if (n_vmatch < 32) {
            char vs[40]; ssidfmt(cands[found].ssid, cands[found].ssid_len, vs);
            int dup = 0;
            for (int v = 0; v < n_vmatch; v++) if (!strcmp(vmatch_ssid[v], vs)) { dup = 1; break; }
            if (!dup) {
                snprintf(vmatch_ssid[n_vmatch], sizeof(vmatch_ssid[0]), "%s", vs);
                vmatch_passidx[n_vmatch] = cands[found].from_store ? -1 : cands[found].pass_idx;
                vmatch_store[n_vmatch]   = cands[found].from_store;
                n_vmatch++;
            }
        }

        /* a verified handshake confirms this PMK for this SSID: record it */
        if (cands[found].ssid_len)
            wd_store_put_pmk(&store, cands[found].ssid, cands[found].ssid_len,
                             cands[found].akm, cands[found].pmk);

        uint8_t cipher = ni && ni->pairwise ? ni->pairwise : 0;
        ukey_t *u = add_ukey(hs->bssid, hs->sta);
        if (u) { u->akm = cands[found].akm; u->cipher_hint = cipher;
                 memcpy(u->kck, ptk, 16); memcpy(u->kek, ptk+16, 16); memcpy(u->tk, ptk+32, 32);
                 u->verified = 1; }

        /* store the PTK */
        u->store_rec = wd_store_put_ptk(&store, hs->bssid, hs->sta, cands[found].akm,
                                        cipher ? cipher : 4, ptk, ptk+16, ptk+32, 1);

        /* GTK from M3 */
        if (hs->have_m3 && hs->m3_keydata_len) {
            uint8_t kd[512]; size_t kdlen = hs->m3_keydata_len;
            if (kdlen > sizeof(kd)) kdlen = sizeof(kd);
            if (hs->m3_encrypted) {
                if (hs->key_desc_ver == WD_KDV_V1_MD5) {
                    wd_rc4_keydata(hs->m3_key_iv, ptk+16, hs->m3_keydata, kdlen, kd);
                } else {
                    if (wd_aes_unwrap(ptk+16, 16, hs->m3_keydata, kdlen, kd) != 0) kdlen = 0;
                    else kdlen -= 8;
                }
            } else {
                memcpy(kd, hs->m3_keydata, kdlen);
            }
            if (kdlen) {
                uint8_t idx=0, gtk[32], glen=0;
                if (dot11_extract_gtk(kd, kdlen, &idx, gtk, &glen) == 0 && glen) {
                    gkey_t *g = add_gkey(hs->bssid, idx);
                    uint8_t gc = (ni && ni->group) ? ni->group : (cipher ? cipher : 4);
                    if (g) { g->cipher = gc; memcpy(g->gtk, gtk, glen); g->gtk_len = glen;
                             g->store_rec = wd_store_put_gtk(&store, hs->bssid, idx, g->cipher, gtk, glen); }
                }
            }
        }
    }

    /* ---------- seed decrypt keys from the store (opportunistic) ---------- */
    for (uint32_t i = 0; i < store.n_ptk; i++) {
        wd_ptk_rec *pr = &store.ptk[i];
        int dup = 0;
        for (int j = 0; j < n_ukeys; j++)
            if (!memcmp(ukeys[j].bssid,pr->bssid,6) && !memcmp(ukeys[j].sta,pr->sta,6) && !memcmp(ukeys[j].tk,pr->tk,32)) { dup=1; break; }
        if (dup) continue;
        ukey_t *u = add_ukey(pr->bssid, pr->sta);
        if (u) { u->akm=pr->akm; u->cipher_hint=pr->cipher; memcpy(u->kck,pr->kck,16);
                 memcpy(u->kek,pr->kek,16); memcpy(u->tk,pr->tk,32); u->store_rec = pr; }
    }
    for (uint32_t i = 0; i < store.n_gtk; i++) {
        wd_gtk_rec *gr = &store.gtk[i];
        int dup = 0;
        for (int j = 0; j < n_gkeys; j++)
            if (!memcmp(gkeys[j].bssid,gr->bssid,6) && gkeys[j].idx==gr->key_idx && gkeys[j].gtk_len==gr->gtk_len && !memcmp(gkeys[j].gtk,gr->gtk,gr->gtk_len)) { dup=1; break; }
        if (dup) continue;
        gkey_t *g = add_gkey(gr->bssid, gr->key_idx);
        if (g) { g->cipher=gr->cipher; memcpy(g->gtk,gr->gtk,gr->gtk_len); g->gtk_len=gr->gtk_len; g->store_rec=gr; }
    }

    /* also record NET info into the store */
    for (int i = 0; i < n_nets; i++)
        if (nets[i].ssid_len)
            wd_store_put_net(&store, nets[i].bssid, nets[i].ssid, nets[i].ssid_len,
                             nets[i].akm, nets[i].pairwise, nets[i].group);

    /* ---------- decrypt pass (parallel) ---------- */
    g_out_linktype = cap.is_ng ? (cap.ng_nif>0?cap.ng_linktype[0]:DLT_RADIOTAP) : cap.linktype;
    for (int i = 0; i < n_chunks; i++) {
        chunks[i].udec = calloc(n_ukeys?n_ukeys:1, sizeof(uint64_t));
        chunks[i].gdec = calloc(n_gkeys?n_gkeys:1, sizeof(uint64_t));
        chunks[i].ucipher = calloc(n_ukeys?n_ukeys:1, 1);
        chunks[i].gcipher = calloc(n_gkeys?n_gkeys:1, 1);
    }
    int nt = opt.threads; if (nt > n_chunks) nt = n_chunks; if (nt < 1) nt = 1;
    pthread_t *th = malloc(sizeof(pthread_t)*nt);

    /* ---------- output (opened lazily on the first frame) ---------- */
    char outpath[4200];
    snprintf(outpath, sizeof(outpath), "%s", out_path);
    uint8_t gh[24];
    uint32_t magic = cap.nano ? 0xa1b23c4du : 0xa1b2c3d4u;
    memcpy(gh,&magic,4); uint16_t vmaj=2,vmin=4; memcpy(gh+4,&vmaj,2); memcpy(gh+6,&vmin,2);
    memset(gh+8,0,8); uint32_t snap=262144; memcpy(gh+16,&snap,4);
    uint32_t lt=g_out_linktype; memcpy(gh+20,&lt,4);
    FILE *of = NULL;                  /* per-file handle (non-merge mode) */
    int open_failed = 0, created = 0, contributed = 0, skipped_merge = 0;

    /* ---------- decrypt + write in waves (bounds memory to ~2*threads chunks) ---------- */
    long tot=0,prot=0,duni=0,dgrp=0,fail=0,pass=0,emit=0;
    int wave = nt * 2; if (wave < 1) wave = 1;
    for (int base_i = 0; base_i < n_chunks; base_i += wave) {
        int hi = base_i + wave; if (hi > n_chunks) hi = n_chunks;
        g_wave_hi = hi;
        atomic_store(&chunk_cursor, base_i);
        for (int i = 0; i < nt; i++) pthread_create(&th[i], NULL, worker, NULL);
        for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
        for (int i = base_i; i < hi; i++) {
            if (chunks[i].out_len && !open_failed && !skipped_merge) {
                if (g_merge_mode) {               /* all inputs -> one merged pcap */
                    if (!g_merge_fp && !g_merge_open_failed) {   /* first frame of the whole run */
                        g_merge_fp = fopen(outpath, "wb");
                        if (!g_merge_fp) { fprintf(stderr, "cannot write %s: %s\n", outpath, strerror(errno)); g_merge_open_failed = 1; }
                        else { fwrite(gh, 1, 24, g_merge_fp); g_merge_lt = g_out_linktype; g_merge_path = out_path; }
                    }
                    if (g_merge_open_failed) open_failed = 1;
                    else if (g_out_linktype != g_merge_lt) {    /* can't share one pcap header */
                        fprintf(stderr, "skipping %s in merged output: link type %d differs from %d (use --out-dir)\n",
                                in_path, g_out_linktype, g_merge_lt);
                        skipped_merge = 1;
                    } else { fwrite(chunks[i].out, 1, chunks[i].out_len, g_merge_fp); contributed = 1; }
                } else {
                    if (!of) {               /* first bytes: create dirs + file now */
                        if (opt.out_dir && mkparents(outpath) != 0) {
                            fprintf(stderr, "cannot create output dir for %s: %s\n", outpath, strerror(errno));
                            open_failed = 1;
                        } else {
                            of = fopen(outpath, "wb");
                            if (!of) { fprintf(stderr, "cannot write %s: %s\n", outpath, strerror(errno)); open_failed = 1; }
                            else { fwrite(gh, 1, 24, of); created = 1; }
                        }
                    }
                    if (of) { fwrite(chunks[i].out, 1, chunks[i].out_len, of); contributed = 1; }
                }
            }
            tot+=chunks[i].n_total; prot+=chunks[i].n_protected;
            duni+=chunks[i].n_dec_uni; dgrp+=chunks[i].n_dec_grp;
            fail+=chunks[i].n_fail; pass+=chunks[i].n_pass; emit+=chunks[i].n_emit;
            for (int k = 0; k < n_ukeys; k++) if (ukeys[k].store_rec) ukeys[k].store_rec->decrypts += chunks[i].udec[k];
            for (int k = 0; k < n_gkeys; k++) if (gkeys[k].store_rec) gkeys[k].store_rec->decrypts += chunks[i].gdec[k];
            free(chunks[i].out); chunks[i].out = NULL;
        }
    }
    if (of) { fclose(of); of = NULL; }   /* merged file is closed once by the caller */

    /* resolve the cipher that actually worked, and write back into the store */
    for (int i = 0; i < n_ukeys; i++) {
        uint8_t cu = 0; long d = 0;
        for (int c = 0; c < n_chunks; c++) { if (chunks[c].ucipher[i]) cu = chunks[c].ucipher[i]; d += chunks[c].udec[i]; }
        if (cu) ukeys[i].cipher_hint = cu;
        if (ukeys[i].store_rec && cu) ukeys[i].store_rec->cipher = cu;
        if (ukeys[i].store_rec && d) ukeys[i].store_rec->last_used = (uint64_t)time(NULL);
        /* credit the PMK for this network so a useful PMK is never "unused" */
        if (d) {
            wd_net_rec *nr = wd_store_find_net(&store, ukeys[i].bssid);
            if (nr && nr->ssid_len) {
                wd_pmk_rec *pr = wd_store_find_pmk(&store, nr->ssid, nr->ssid_len);
                if (pr) { pr->decrypts += (uint64_t)d; pr->last_used = (uint64_t)time(NULL); }
            }
        }
    }
    for (int i = 0; i < n_gkeys; i++) {
        uint8_t cu = 0;
        for (int c = 0; c < n_chunks; c++) if (chunks[c].gcipher[i]) cu = chunks[c].gcipher[i];
        if (cu) gkeys[i].cipher = cu;
        if (gkeys[i].store_rec && cu) gkeys[i].store_rec->cipher = cu;
    }

    /* ---------- report ---------- */
    fprintf(stderr, "== wifi-decrypt ==\n");
    fprintf(stderr, "input : %s (%ld frames)\n", in_path, total);
    if (g_merge_mode) {
        if (contributed)        fprintf(stderr, "output: merged -> %s\n", outpath);
        else if (skipped_merge) fprintf(stderr, "output: (skipped - link type differs from merged file)\n");
        else                    fprintf(stderr, "output: (nothing to merge)\n");
    } else {
        if (created) fprintf(stderr, "output: %s\n", outpath);
        else         fprintf(stderr, "output: (nothing to write - no file created)\n");
    }
    if (n_nets) {
        fprintf(stderr, "networks:\n");
        for (int i = 0; i < n_nets; i++) {
            char bs[18], ss[100]; macfmt(nets[i].bssid, bs); ssidfmt(nets[i].ssid, nets[i].ssid_len, ss);
            uint8_t eff = nets[i].pairwise;
            for (int k = 0; k < n_ukeys; k++) if (!memcmp(ukeys[k].bssid, nets[i].bssid, 6) && ukeys[k].cipher_hint) { eff = ukeys[k].cipher_hint; break; }
            const char *pw = eff==2?"TKIP":eff==4?"CCMP":eff?"other":"?";
            fprintf(stderr, "  %s  SSID=\"%s\"  cipher=%s%s\n", bs, ss, pw, nets[i].sae?"  [WPA3-SAE: cannot decrypt]":"");
        }
    }
    { const char *G = isatty(2) ? "\033[32m" : "", *R = isatty(2) ? "\033[0m" : "";
      for (int v = 0; v < n_vmatch; v++) {
        if (vmatch_passidx[v] >= 0)
            fprintf(stderr, "%sPASSPHRASE OK%s: \"%s\" verified for SSID \"%s\"\n",
                    G, R, opt.passphrases[vmatch_passidx[v]], vmatch_ssid[v]);
        else if (vmatch_store[v])
            fprintf(stderr, "%sKEY OK%s: stored PMK verified for SSID \"%s\"\n", G, R, vmatch_ssid[v]);
        else
            fprintf(stderr, "%sKEY OK%s: supplied PMK (-k) verified for SSID \"%s\"\n", G, R, vmatch_ssid[v]);
      } }

    if (saw_sae)
        fprintf(stderr, "warning: WPA3-SAE network(s) present cannot be decrypted with a passphrase alone\n");

    if (n_eapol == 0 && hs_verified == 0 && n_ukeys == 0)
        fprintf(stderr, "warning: No EAPOL 4-way handshake observed: cannot derive session keys\n");
    else if (hs_complete == 0 && n_eapol > 0)
        fprintf(stderr, "warning: EAPOL frames present but no complete 4-way handshake captured\n");
    else if (hs_complete > 0 && hs_verified == 0)
        fprintf(stderr, "warning: handshake MIC did not verify for any candidate SSID: wrong passphrase?\n");

    fprintf(stderr, "handshakes: %d complete, %d verified; %d unicast key(s), %d group key(s)\n",
            hs_complete, hs_verified, n_ukeys, n_gkeys);
    if (opt.verbose) {
        for (int i = 0; i < n_ukeys; i++) {
            char bs[18], ss[18]; macfmt(ukeys[i].bssid, bs); macfmt(ukeys[i].sta, ss);
            long d=0; for (int c=0;c<n_chunks;c++) d+=chunks[c].udec[i];
            fprintf(stderr, "  PTK %s <-> %s  %s  decrypted %ld%s\n", bs, ss,
                    ukeys[i].cipher_hint==2?"TKIP":ukeys[i].cipher_hint==4?"CCMP":"?", d,
                    ukeys[i].verified?"":"  (from store)");
        }
    }
    fprintf(stderr, "frames: %ld total, %ld protected data, %ld decrypted (%ld unicast + %ld group), %ld failed, %ld passthrough\n",
            tot, prot, duni+dgrp, duni, dgrp, fail, pass);
    if (opt.ip_only || opt.only_decrypted)
        fprintf(stderr, "written: %ld frames%s%s\n", emit,
                opt.ip_only ? " (IP-only)" : "",
                opt.only_decrypted ? " (decrypted-only)" : "");

    /* free per-file allocations (the caller may process more files) */
    free(th);
    for (int i = 0; i < n_chunks; i++) {
        free(chunks[i].udec); free(chunks[i].gdec);
        free(chunks[i].ucipher); free(chunks[i].gcipher);
    }
    free(chunks); chunks = NULL; n_chunks = 0;

    munmap(base, st.st_size);

    long decrypted = duni + dgrp;
    if (fs) {
        fs->in = in_path; fs->out = out_path;
        fs->total = tot; fs->prot = prot; fs->dec = decrypted; fs->emit = emit;
        fs->verified = hs_verified; fs->contributed = contributed;
        fs->skipped_merge = skipped_merge; fs->ok = decrypted > 0;
    }
    if (open_failed) return 1;          /* could not write what we decrypted */
    return decrypted > 0 ? 0 : 1;
}

/* ================================================================== */
/* --crack: recover passphrases for stored/scanned handshakes         */
/* ================================================================== */
typedef struct {
    uint8_t bssid[6], sta[6];
    uint8_t ssid[32]; int ssid_len;
    int akm, ver, cipher;
    uint8_t anonce[32], snonce[32], mic[16];
    uint8_t eapol[WD_HS_EAPOL_MAX]; int eapol_len;
    int from_store;
    _Atomic int solved;
    char pass[64];
    uint8_t pmk[32];
} ctgt_t;

static ctgt_t *ctgt; static int n_ctgt, cap_ctgt;
typedef struct { uint8_t s[32]; int len; } ssid_t;
static ssid_t cssid[256]; static int n_cssid;

static _Atomic int c_solved;
static _Atomic uint_least64_t c_tried;
static pthread_mutex_t res_lock = PTHREAD_MUTEX_INITIALIZER;

/* Per-SSID crack job: its own candidate stream (so pausing one preserves its
 * position instead of skipping candidates), progress, and pause/done state. */
typedef struct {
    wd_candgen gen;
    _Atomic uint_least64_t tried;
    _Atomic int paused;              /* user toggled off: excluded from workers */
    _Atomic int done;                /* all its handshakes solved, or exhausted */
    int si;                          /* index into cssid[] */
} sjob_t;
static sjob_t *sjobs; static int n_sjobs;
static _Atomic int sj_cursor;        /* round-robin pick cursor */
static _Atomic int crack_abort;     /* 'q' pressed in the interactive view */

/* ---- live progress bars (one per SSID), interactive when stdin is a tty ---- */
static volatile int prog_running;
static uint64_t      prog_keyspace;      /* candidates per SSID (each iterates it) */
static _Atomic int   ui_sel;             /* highlighted row (sjob index) */
static _Atomic int   ui_scroll;          /* first visible row */

static uint64_t count_lines(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[65536]; uint64_t n = 0; size_t r; int last = '\n';
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) {
        for (size_t i = 0; i < r; i++) if (buf[i] == '\n') n++;
        last = buf[r-1];
    }
    if (last != '\n') n++;     /* unterminated final line */
    fclose(f);
    return n;
}

static uint64_t crack_keyspace(char **files, int nfiles, int nrules,
                               const char *mask, const char *const cs[4], int use_pat)
{
    uint64_t ks = 0;
    if (use_pat)
        for (int i = 0; i < wd_n_patterns; i++) {
            size_t l = strlen(wd_patterns[i]); if (l >= 8 && l <= 63) ks++;
        }
    uint64_t words = 0;
    for (int i = 0; i < nfiles; i++) words += count_lines(files[i]);
    ks += words;                               /* plain-word phase */
    if (nrules > 0) {
        uint64_t add = words * (uint64_t)nrules;
        ks = (add > UINT64_MAX - ks) ? UINT64_MAX : ks + add;
    }
    if (mask) {
        uint64_t m = wd_mask_count(mask, cs);
        ks = (m > UINT64_MAX - ks) ? UINT64_MAX : ks + m;
    }
    return ks;
}

/* How many table rows fit (leave room for a header + footer). */
static int prog_visible_rows(void)
{
    struct winsize ws;
    int rows = 24;
    if (ioctl(2, TIOCGWINSZ, &ws) == 0 && ws.ws_row) rows = ws.ws_row;
    int v = rows - 3;                      /* header + hint lines */
    if (v < 1) v = 1;
    if (v > n_sjobs) v = n_sjobs;
    return v;
}

/* Redraw one line per *SSID* (the PMK is derived once per SSID and shared by
 * every BSSID), with a scroll window, a highlighted row, and pause markers. */
static void prog_render(int *shown, int interactive)
{
    if (*shown) fprintf(stderr, "\033[%dA", *shown);   /* cursor up over last frame */
    char ss[100];
    const int W = 22;
    int sel = atomic_load(&ui_sel);
    int vis = n_sjobs ? prog_visible_rows() : 0;
    int top = atomic_load(&ui_scroll);
    if (sel < top) top = sel;
    if (sel >= top + vis) top = sel - vis + 1;
    if (top < 0) top = 0;
    if (top > n_sjobs - vis) top = n_sjobs > vis ? n_sjobs - vis : 0;
    atomic_store(&ui_scroll, top);

    int lines = 0;
    if (interactive) {
        int act = 0; for (int i=0;i<n_sjobs;i++) if(!atomic_load(&sjobs[i].paused)&&!atomic_load(&sjobs[i].done)) act++;
        fprintf(stderr, "\033[K  \033[1mcracking %d SSID(s)\033[0m  %d active  "
                "\033[2m[\342\206\221\342\206\223 select  space pause  o solo  q stop]\033[0m\n",
                n_sjobs, act);
        lines++;
    }
    for (int r = 0; r < vis; r++) {
        int j = top + r;
        if (j >= n_sjobs) break;
        sjob_t *sj = &sjobs[j];
        int si = sj->si;
        int n = 0, done_n = 0; const char *pass = NULL;
        for (int t = 0; t < n_ctgt; t++) {
            ctgt_t *tg = &ctgt[t];
            if (tg->ssid_len != cssid[si].len || memcmp(tg->ssid, cssid[si].s, cssid[si].len)) continue;
            n++;
            if (atomic_load(&tg->solved)) { done_n++; if (!pass) pass = tg->pass; }
        }
        ssidfmt(cssid[si].s, cssid[si].len, ss);
        int alldone = (done_n == n);
        uint64_t tr = (uint64_t)atomic_load(&sj->tried);
        double f = alldone ? 1.0 : (prog_keyspace ? (double)tr/(double)prog_keyspace : 0.0);
        if (f > 1.0) f = 1.0;
        char bar[32]; int fill = (int)(f * W);
        for (int i = 0; i < W; i++) bar[i] = i < fill ? '#' : '-';
        bar[W] = 0;
        char ap[12]; snprintf(ap, sizeof(ap), "%dx AP%s", n, n==1?"":"s");
        const char *cur = (interactive && j==sel) ? "\033[7m" : "";   /* reverse-video cursor */
        const char *end = (interactive && j==sel) ? "\033[0m" : "";
        char state[48];
        if (alldone)                         snprintf(state,sizeof(state),"CRACKED: %s", pass?pass:"");
        else if (atomic_load(&sj->paused))   snprintf(state,sizeof(state),"%3d%% PAUSED", (int)(f*100));
        else if (atomic_load(&sj->done))     snprintf(state,sizeof(state),"%3d%% exhausted", (int)(f*100));
        else if (done_n)                     snprintf(state,sizeof(state),"%d/%d solved %3d%%", done_n,n,(int)(f*100));
        else                                 snprintf(state,sizeof(state),"%3d%%", (int)(f*100));
        fprintf(stderr, "\033[K%s  %-16.16s %-6s [%s] %s%s\n", cur, ss, ap, bar, state, end);
        lines++;
    }
    *shown = lines;
    fflush(stderr);
}

/* Act on one keypress in the interactive crack view. */
static void prog_key(int c, int c2, int c3)
{
    if (!n_sjobs) return;
    int sel = atomic_load(&ui_sel);
    if (c == 27 && c2 == '[') {                 /* arrow escape sequence */
        if (c3 == 'A' && sel > 0) atomic_store(&ui_sel, sel-1);           /* up */
        else if (c3 == 'B' && sel < n_sjobs-1) atomic_store(&ui_sel, sel+1); /* down */
        return;
    }
    if (c == ' ') {                             /* toggle pause on the selected SSID */
        int p = atomic_load(&sjobs[sel].paused);
        atomic_store(&sjobs[sel].paused, !p);
    } else if (c == 'o' || c == 'O') {          /* solo: pause all others (toggle) */
        int others_paused = 1;
        for (int i=0;i<n_sjobs;i++) if (i!=sel && !atomic_load(&sjobs[i].paused)) { others_paused=0; break; }
        for (int i=0;i<n_sjobs;i++) atomic_store(&sjobs[i].paused, others_paused?0:(i!=sel));
    } else if (c == 'q' || c == 'Q') {
        atomic_store(&crack_abort, 1);
    }
}

static struct termios g_saved_tio; static int g_tio_raw;
static void prog_input_setup(void)
{
    struct termios t;
    if (tcgetattr(0, &t) == 0) {
        g_saved_tio = t;
        t.c_lflag &= ~(ICANON | ECHO);
        t.c_cc[VMIN] = 0; t.c_cc[VTIME] = 0;
        if (tcsetattr(0, TCSANOW, &t) == 0) g_tio_raw = 1;
    }
}
static void prog_input_restore(void)
{
    if (g_tio_raw) { tcsetattr(0, TCSANOW, &g_saved_tio); g_tio_raw = 0; }
}

static void *crack_progress(void *arg)
{
    (void)arg;
    if (!isatty(2)) return NULL;          /* no bars when stderr isn't a terminal */
    int interactive = isatty(0);          /* keyboard control needs a tty on stdin */
    if (interactive) prog_input_setup();
    int shown = 0;
    while (prog_running) {
        /* poll stdin so key presses are handled promptly between redraws */
        if (interactive) {
            struct pollfd pfd = { .fd = 0, .events = POLLIN };
            if (poll(&pfd, 1, 150) > 0 && (pfd.revents & POLLIN)) {
                uint8_t buf[8]; int r = (int)read(0, buf, sizeof(buf));
                for (int i = 0; i < r; i++) {
                    if (buf[i]==27 && i+2<r && buf[i+1]=='[') { prog_key(27,'[',buf[i+2]); i+=2; }
                    else prog_key(buf[i], 0, 0);
                }
            }
        } else {
            struct timespec ts = {0, 150*1000*1000}; nanosleep(&ts, NULL);
        }
        prog_render(&shown, interactive);
    }
    prog_render(&shown, interactive);     /* final frame */
    if (interactive) prog_input_restore();
    return NULL;
}

static void crack_add_target(const uint8_t bssid[6], const uint8_t sta[6],
                             const uint8_t *ssid, int ssid_len, int akm, int ver,
                             int cipher, const uint8_t anonce[32], const uint8_t snonce[32],
                             const uint8_t mic[16], const uint8_t *eapol, int eapol_len,
                             int from_store)
{
    if (ssid_len <= 0 || eapol_len <= 0 || eapol_len > WD_HS_EAPOL_MAX) return;
    for (int i = 0; i < n_ctgt; i++) {
        ctgt_t *t = &ctgt[i];
        if (!memcmp(t->bssid,bssid,6) && !memcmp(t->sta,sta,6) &&
            t->ssid_len==ssid_len && !memcmp(t->ssid,ssid,ssid_len) &&
            !memcmp(t->anonce,anonce,32) && !memcmp(t->snonce,snonce,32)) return;
    }
    if (n_ctgt >= cap_ctgt) { cap_ctgt = cap_ctgt ? cap_ctgt*2 : 16; ctgt = realloc(ctgt, sizeof(ctgt_t)*cap_ctgt); }
    ctgt_t *t = &ctgt[n_ctgt++];
    memset(t, 0, sizeof(*t));
    memcpy(t->bssid,bssid,6); memcpy(t->sta,sta,6);
    memcpy(t->ssid,ssid,ssid_len); t->ssid_len=ssid_len;
    t->akm=akm; t->ver=ver; t->cipher=cipher?cipher:WD_CIPHER_CCMP;
    memcpy(t->anonce,anonce,32); memcpy(t->snonce,snonce,32); memcpy(t->mic,mic,16);
    memcpy(t->eapol,eapol,eapol_len); t->eapol_len=eapol_len;
    t->from_store=from_store;

    int dup=0;
    for (int i=0;i<n_cssid;i++) if (cssid[i].len==ssid_len && !memcmp(cssid[i].s,ssid,ssid_len)){dup=1;break;}
    if (!dup && n_cssid<256) { memcpy(cssid[n_cssid].s,ssid,ssid_len); cssid[n_cssid].len=ssid_len; n_cssid++; }
}

/* scan one pcap: populate handshakes and SSID map, add complete ones as targets
 * (and persist them to the store so they can be re-cracked later). */
static void crack_scan_pcap(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno)); return; }
    struct stat st; if (fstat(fd,&st)!=0 || st.st_size<=0) { close(fd); return; }
    uint8_t *base = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) { fprintf(stderr, "mmap %s failed\n", path); return; }

    static cap_t cap; g_cap = &cap;
    if (cap_open(&cap, base, st.st_size) != 0) {
        fprintf(stderr, "%s: unrecognised capture format\n", path);
        munmap(base, st.st_size); return;
    }
    n_nets = 0; hss_reset();                       /* fresh per file */

    size_t start_off = cap.is_ng ? 0 : cap.data_off;
    iter_t it; iter_init(&it, &cap, start_off, 0);
    rec_t r;
    while (iter_next(&it, &r)) {
        int fcs, fo;
        int l2 = dot11_l2_offset(r.linktype, r.pkt, r.caplen, &fcs, &fo);
        if (l2 < 0 || (uint32_t)l2 > r.caplen) continue;
        const uint8_t *mpdu = r.pkt + l2;
        uint32_t mlen = r.caplen - l2;
        if (fcs && mlen >= 4) mlen -= 4;
        dot11_t h;
        if (mlen < 24 || dot11_parse(mpdu, mlen, &h) != 0) continue;
        if (h.type == 0 && (h.subtype==8||h.subtype==5||h.subtype==0||h.subtype==2))
            handle_mgmt_ssid(&h, mpdu, mlen);
        else if (h.type == 2) {
            uint32_t el;
            if (dot11_find_eapol(mpdu, h.hdrlen, mlen, &el)) handle_eapol(&h, mpdu, mlen);
        }
    }

    int added = 0;
    for (int i = 0; i < n_hss; i++) {
        hs_t *hs = &hss[i];
        if (!(hs->have_anonce && hs->have_snonce && hs->have_mic) || !hs->mic_frame) continue;
        int elen = (int)hs->mic_len; if (elen > WD_HS_EAPOL_MAX) continue;
        netinfo_t *ni = net_get(hs->bssid);
        if (ni && ni->ssid_len) {
            crack_add_target(hs->bssid, hs->sta, ni->ssid, ni->ssid_len, ni->akm,
                             hs->key_desc_ver, ni->pairwise, hs->anonce, hs->snonce,
                             hs->mic, hs->mic_frame, elen, 0);
            if (opt.use_store)
                wd_store_put_hs(&store, hs->bssid, hs->sta, ni->ssid, ni->ssid_len,
                                ni->akm, hs->key_desc_ver, hs->anonce, hs->snonce,
                                hs->mic, hs->mic_frame, (uint16_t)elen);
            added++;
        } else {
            /* SSID unknown (hidden / no beacon): try every SSID seen in this file */
            for (int j = 0; j < n_nets; j++) if (nets[j].ssid_len)
                crack_add_target(hs->bssid, hs->sta, nets[j].ssid, nets[j].ssid_len,
                                 nets[j].akm, hs->key_desc_ver, nets[j].pairwise,
                                 hs->anonce, hs->snonce, hs->mic, hs->mic_frame, elen, 0);
        }
    }
    fprintf(stderr, "scanned %s: %d complete handshake(s)\n", path, added);
    munmap(base, st.st_size);
}

/* Pick the next SSID job to work on: round-robin across jobs that are neither
 * paused nor done. Returns -1 if none are currently runnable. */
static int sj_pick(void)
{
    for (int k = 0; k < n_sjobs; k++) {
        int i = (int)((unsigned)atomic_fetch_add(&sj_cursor, 1) % (unsigned)n_sjobs);
        if (!atomic_load(&sjobs[i].done) && !atomic_load(&sjobs[i].paused)) return i;
    }
    return -1;
}

static void *crack_worker(void *arg)
{
    (void)arg;
    char batch[128][64];
    for (;;) {
        if (atomic_load(&crack_abort) || atomic_load(&c_solved) >= n_ctgt) break;
        int pick = sj_pick();
        if (pick < 0) {
            /* all remaining jobs are paused (or everything is done) */
            int anyleft = 0;
            for (int i = 0; i < n_sjobs; i++) if (!atomic_load(&sjobs[i].done)) { anyleft = 1; break; }
            if (!anyleft) break;
            struct timespec ts = {0, 40*1000*1000}; nanosleep(&ts, NULL);   /* idle while paused */
            continue;
        }
        sjob_t *sj = &sjobs[pick];
        int si = sj->si;
        int m = wd_candgen_next(&sj->gen, batch, 128);
        if (m == 0) { atomic_store(&sj->done, 1); continue; }   /* this SSID exhausted */
        for (int b = 0; b < m; b++) {
            const char *cand = batch[b];
            uint8_t pmk[32];
            if (wd_pbkdf2_pmk(cand, cssid[si].s, cssid[si].len, pmk) != 0) continue;
            for (int t = 0; t < n_ctgt; t++) {
                ctgt_t *tg = &ctgt[t];
                if (atomic_load(&tg->solved)) continue;
                if (tg->ssid_len!=cssid[si].len || memcmp(tg->ssid,cssid[si].s,cssid[si].len)) continue;
                uint8_t ptk[64], mic[16];
                wd_derive_ptk(pmk, tg->akm?tg->akm:WD_AKM_PSK, tg->bssid, tg->sta,
                              tg->anonce, tg->snonce, ptk, 64);
                wd_eapol_mic(tg->ver, ptk, tg->eapol, tg->eapol_len, mic);
                if (memcmp(mic, tg->mic, 16) == 0) {
                    pthread_mutex_lock(&res_lock);
                    if (!atomic_load(&tg->solved)) {
                        /* write pass/pmk before publishing solved, so the
                         * progress thread never reads a torn passphrase */
                        snprintf(tg->pass, sizeof(tg->pass), "%s", cand);
                        memcpy(tg->pmk, pmk, 32);
                        atomic_store(&tg->solved, 1);
                        atomic_fetch_add(&c_solved, 1);
                    }
                    pthread_mutex_unlock(&res_lock);
                }
            }
        }
        atomic_fetch_add(&sj->tried, (uint_least64_t)m);
        atomic_fetch_add(&c_tried, (uint_least64_t)m);
        /* mark this SSID done once all its handshakes are solved */
        int left = 0;
        for (int t = 0; t < n_ctgt; t++)
            if (!atomic_load(&ctgt[t].solved) && ctgt[t].ssid_len==cssid[si].len &&
                !memcmp(ctgt[t].ssid,cssid[si].s,cssid[si].len)) { left = 1; break; }
        if (!left) atomic_store(&sj->done, 1);
    }
    return NULL;
}

/* try PMKs already in the store (instant, no cracking) */
static void crack_try_known_pmks(void)
{
    for (uint32_t k = 0; k < store.n_pmk; k++) {
        wd_pmk_rec *pm = &store.pmk[k];
        for (int t = 0; t < n_ctgt; t++) {
            ctgt_t *tg = &ctgt[t];
            if (atomic_load(&tg->solved)) continue;
            if (tg->ssid_len != pm->ssid_len || memcmp(tg->ssid, pm->ssid, pm->ssid_len)) continue;
            uint8_t ptk[64], mic[16];
            wd_derive_ptk(pm->pmk, tg->akm?tg->akm:WD_AKM_PSK, tg->bssid, tg->sta,
                          tg->anonce, tg->snonce, ptk, 64);
            wd_eapol_mic(tg->ver, ptk, tg->eapol, tg->eapol_len, mic);
            if (memcmp(mic, tg->mic, 16) == 0) {
                atomic_store(&tg->solved, 1);
                snprintf(tg->pass, sizeof(tg->pass), "%s", "(stored PMK)");
                memcpy(tg->pmk, pm->pmk, 32);
                atomic_fetch_add(&c_solved, 1);
            }
        }
    }
}

/* try the passphrases given with -p (already url-decoded) against all targets */
static void crack_try_passphrases(void)
{
    for (int pi = 0; pi < opt.n_pass; pi++) {
        for (int si = 0; si < n_cssid; si++) {
            int any = 0;
            for (int t = 0; t < n_ctgt; t++)
                if (!atomic_load(&ctgt[t].solved) && ctgt[t].ssid_len==cssid[si].len &&
                    !memcmp(ctgt[t].ssid,cssid[si].s,cssid[si].len)) { any=1; break; }
            if (!any) continue;
            uint8_t pmk[32];
            if (wd_pbkdf2_pmk(opt.passphrases[pi], cssid[si].s, cssid[si].len, pmk) != 0) continue;
            for (int t = 0; t < n_ctgt; t++) {
                ctgt_t *tg = &ctgt[t];
                if (atomic_load(&tg->solved)) continue;
                if (tg->ssid_len!=cssid[si].len || memcmp(tg->ssid,cssid[si].s,cssid[si].len)) continue;
                uint8_t ptk[64], mic[16];
                wd_derive_ptk(pmk, tg->akm?tg->akm:WD_AKM_PSK, tg->bssid, tg->sta,
                              tg->anonce, tg->snonce, ptk, 64);
                wd_eapol_mic(tg->ver, ptk, tg->eapol, tg->eapol_len, mic);
                if (memcmp(mic, tg->mic, 16) == 0) {
                    atomic_store(&tg->solved, 1);
                    snprintf(tg->pass, sizeof(tg->pass), "%s", opt.passphrases[pi]);
                    memcpy(tg->pmk, pmk, 32);
                    atomic_fetch_add(&c_solved, 1);
                }
            }
        }
    }
}

/* add every regular file in a directory (or the path itself if a file) */
static void add_wordlist_path(const char *path, char ***files, int *n, int *cap)
{
    struct stat st;
    if (stat(path, &st) != 0) { fprintf(stderr, "wordlist %s: %s\n", path, strerror(errno)); return; }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path); if (!d) return;
        struct dirent *de;
        while ((de = readdir(d))) {
            if (de->d_name[0] == '.') continue;
            char p[4096]; snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
            struct stat s2; if (stat(p,&s2)==0 && S_ISREG(s2.st_mode)) {
                if (*n >= *cap) { *cap = *cap?*cap*2:8; *files = realloc(*files, sizeof(char*)*(*cap)); }
                (*files)[(*n)++] = strdup(p);
            }
        }
        closedir(d);
    } else {
        if (*n >= *cap) { *cap = *cap?*cap*2:8; *files = realloc(*files, sizeof(char*)*(*cap)); }
        (*files)[(*n)++] = strdup(path);
    }
}

/* Solve the targets currently in ctgt[]/cssid[] using, in order: stored PMKs,
 * -p passphrases, then the built-in patterns / wordlists / rules / mask
 * pipeline. Fills each solved target's pass/pmk. Returns candidates tried. */
static uint64_t crack_solve_targets(void)
{
    crack_try_known_pmks();
    crack_try_passphrases();

    char **files=NULL; int nfiles=0, capf=0;
    char **rules=NULL; int nrules=0, capr=0;
    for (int i = 0; i < opt.n_wl; i++) add_wordlist_path(opt.wl[i], &files, &nfiles, &capf);
    for (int i = 0; i < opt.n_rulefiles; i++) {
        FILE *f = fopen(opt.rulefiles[i], "r");
        if (!f) { fprintf(stderr, "rules %s: %s\n", opt.rulefiles[i], strerror(errno)); continue; }
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            size_t l=strlen(line); while(l && (line[l-1]=='\n'||line[l-1]=='\r')) line[--l]=0;
            if (!line[0] || line[0]=='#') continue;
            if (nrules>=capr) { capr=capr?capr*2:64; rules=realloc(rules,sizeof(char*)*capr); }
            rules[nrules++]=strdup(line);
        }
        fclose(f);
    }

    if (atomic_load(&c_solved) < n_ctgt) {
        /* One candidate generator per SSID that still has an unsolved handshake,
         * each independently positioned so a paused SSID resumes where it left
         * off. The generators share the (read-only) files/rules arrays. */
        sjobs = calloc(n_cssid ? n_cssid : 1, sizeof(sjob_t));
        n_sjobs = 0;
        for (int si = 0; si < n_cssid; si++) {
            int unsolved = 0;
            for (int t = 0; t < n_ctgt; t++)
                if (!atomic_load(&ctgt[t].solved) && ctgt[t].ssid_len==cssid[si].len &&
                    !memcmp(ctgt[t].ssid,cssid[si].s,cssid[si].len)) { unsolved = 1; break; }
            if (!unsolved) continue;
            sjob_t *sj = &sjobs[n_sjobs++];
            sj->si = si;
            sj->gen.use_patterns = !opt.no_patterns;
            sj->gen.files = files; sj->gen.nfiles = nfiles;
            sj->gen.rules = rules; sj->gen.nrules = nrules;
            sj->gen.mask = opt.mask;
            for (int i=0;i<4;i++) sj->gen.cs[i]=opt.cs[i];
            sj->gen.url_decode = opt.url_decode;
            wd_candgen_start(&sj->gen);
        }

        if (n_sjobs > 0) {
            atomic_store(&ui_sel, 0); atomic_store(&ui_scroll, 0); atomic_store(&crack_abort, 0);
            prog_keyspace = crack_keyspace(files, nfiles, nrules, opt.mask, opt.cs, !opt.no_patterns);
            prog_running = 1;
            pthread_t pth; int have_prog = (pthread_create(&pth, NULL, crack_progress, NULL) == 0);

            int nth = opt.threads>0?opt.threads:1;
            pthread_t *th = malloc(sizeof(pthread_t)*nth);
            for (int i=0;i<nth;i++) pthread_create(&th[i],NULL,crack_worker,NULL);
            for (int i=0;i<nth;i++) pthread_join(th[i],NULL);
            free(th);

            prog_running = 0;
            if (have_prog) pthread_join(pth, NULL);
            for (int i=0;i<n_sjobs;i++) wd_candgen_free(&sjobs[i].gen);
        }
        free(sjobs); sjobs = NULL; n_sjobs = 0;
    }

    for (int i=0;i<nfiles;i++) free(files[i]);
    free(files);
    for (int i=0;i<nrules;i++) free(rules[i]);
    free(rules);
    return (uint64_t)atomic_load(&c_tried);
}

/* Normal-decrypt path: attempt to recover PMKs for the capture's handshakes
 * using the full pipeline, and feed any recovered PMK back into cands[] so the
 * session-key derivation below picks it up. Handshakes already covered by a
 * candidate PMK / -p are solved in the fast pre-pass, so the slow pipeline
 * only runs for the ones that still need it. */
static void crack_augment_candidates(void)
{
    n_ctgt = 0; n_cssid = 0;
    atomic_store(&c_solved, 0); atomic_store(&c_tried, 0);

    for (int i = 0; i < n_hss; i++) {
        hs_t *hs = &hss[i];
        if (!(hs->have_anonce && hs->have_snonce && hs->have_mic) || !hs->mic_frame) continue;
        int elen = (int)hs->mic_len; if (elen > WD_HS_EAPOL_MAX) continue;
        netinfo_t *ni = NULL;
        for (int j = 0; j < n_nets; j++) if (!memcmp(nets[j].bssid, hs->bssid, 6)) { ni = &nets[j]; break; }
        if (ni && ni->ssid_len)
            crack_add_target(hs->bssid, hs->sta, ni->ssid, ni->ssid_len, ni->akm,
                             hs->key_desc_ver, ni->pairwise, hs->anonce, hs->snonce,
                             hs->mic, hs->mic_frame, elen, 0);
        else
            for (int j = 0; j < n_nets; j++) if (nets[j].ssid_len)
                crack_add_target(hs->bssid, hs->sta, nets[j].ssid, nets[j].ssid_len,
                                 nets[j].akm, hs->key_desc_ver, nets[j].pairwise,
                                 hs->anonce, hs->snonce, hs->mic, hs->mic_frame, elen, 0);
    }
    if (n_ctgt == 0) return;

    uint64_t tried = crack_solve_targets();

    for (int t = 0; t < n_ctgt; t++) {
        ctgt_t *tg = &ctgt[t];
        if (!atomic_load(&tg->solved)) continue;
        int dup = 0;
        for (int c = 0; c < n_cands; c++)
            if (cands[c].ssid_len==tg->ssid_len && !memcmp(cands[c].ssid,tg->ssid,tg->ssid_len) &&
                !memcmp(cands[c].pmk,tg->pmk,32)) { dup=1; break; }
        if (dup || n_cands >= 256) continue;
        memcpy(cands[n_cands].ssid, tg->ssid, tg->ssid_len);
        cands[n_cands].ssid_len = tg->ssid_len;
        memcpy(cands[n_cands].pmk, tg->pmk, 32);
        cands[n_cands].akm = tg->akm;
        cands[n_cands].from_store = 1;
        cands[n_cands].pass_idx = -1;
        n_cands++;
    }
    if (tried)
        fprintf(stderr, "crack: recovered %d/%d handshake(s) by trying %llu candidate(s)\n",
                atomic_load(&c_solved), n_ctgt, (unsigned long long)tried);
    free(ctgt); ctgt=NULL; n_ctgt=cap_ctgt=0; n_cssid=0;
}

static int run_crack(void)
{
    /* 1. targets from the store (unsolved handshakes) */
    for (uint32_t i = 0; i < store.n_hs; i++) {
        wd_hs_rec *r = &store.hs[i];
        if (r->flags & WD_HS_SOLVED) continue;
        crack_add_target(r->bssid, r->sta, r->ssid, r->ssid_len, r->akm, r->ver,
                         0, r->anonce, r->snonce, r->mic, r->eapol, r->eapol_len, 1);
    }
    /* 2. targets from any pcaps on the command line (directories expanded) */
    for (int i = 0; i < g_njobs; i++) crack_scan_pcap(g_jobs[i].in);

    if (n_ctgt == 0) {
        fprintf(stderr, "no handshakes to crack (store has none and no pcap supplied)\n");
        return 1;
    }
    fprintf(stderr, "cracking %d handshake(s) across %d unique SSID(s) "
                    "(the key search runs once per SSID, then every matching BSSID is tried)\n",
            n_ctgt, n_cssid);

    /* 3-4. solve with the full pipeline */
    uint64_t tried = crack_solve_targets();

    /* 5. persist results: PMK, PTK, mark handshakes solved */
    for (int t = 0; t < n_ctgt; t++) {
        ctgt_t *tg = &ctgt[t];
        if (!atomic_load(&tg->solved)) continue;
        if (opt.use_store) {
            wd_store_put_pmk(&store, tg->ssid, tg->ssid_len, tg->akm, tg->pmk);
            uint8_t ptk[64];
            wd_derive_ptk(tg->pmk, tg->akm?tg->akm:WD_AKM_PSK, tg->bssid, tg->sta,
                          tg->anonce, tg->snonce, ptk, 64);
            wd_store_put_ptk(&store, tg->bssid, tg->sta, tg->akm, tg->cipher,
                             ptk, ptk+16, ptk+32, 1);
            for (uint32_t i = 0; i < store.n_hs; i++)
                if (!memcmp(store.hs[i].bssid, tg->bssid, 6) && !memcmp(store.hs[i].sta, tg->sta, 6)) {
                    store.hs[i].flags |= WD_HS_SOLVED;
                    if (!store.hs[i].ssid_len) { store.hs[i].ssid_len=tg->ssid_len; memcpy(store.hs[i].ssid,tg->ssid,tg->ssid_len); }
                }
        }
    }
    /* bump tries on handshakes we attacked but didn't solve */
    if (opt.use_store) for (uint32_t i=0;i<store.n_hs;i++)
        if (!(store.hs[i].flags & WD_HS_SOLVED)) store.hs[i].tries += tried;

    /* 6. report, grouped by SSID (the key is per-SSID; BSSIDs just share it) */
    char bs[18], ss[100];
    int solved = atomic_load(&c_solved);
    fprintf(stderr, "\n== crack results ==  %d/%d handshake(s) solved across %d SSID(s), %llu candidates tried\n",
            solved, n_ctgt, n_cssid, (unsigned long long)tried);
    for (int si = 0; si < n_cssid; si++) {
        const char *pass = NULL; int n = 0;
        for (int t = 0; t < n_ctgt; t++) {
            ctgt_t *tg = &ctgt[t];
            if (tg->ssid_len!=cssid[si].len || memcmp(tg->ssid,cssid[si].s,cssid[si].len)) continue;
            n++; if (atomic_load(&tg->solved) && !pass) pass = tg->pass;
        }
        if (n == 0) continue;
        ssidfmt(cssid[si].s, cssid[si].len, ss);
        if (pass) fprintf(stderr, "  [+] %-20s ->  %s   (%d AP%s)\n", ss, pass, n, n==1?"":"s");
        else      fprintf(stderr, "  [-] %-20s (not found)   (%d AP%s)\n", ss, n, n==1?"":"s");
        for (int t = 0; t < n_ctgt; t++) {
            ctgt_t *tg = &ctgt[t];
            if (tg->ssid_len!=cssid[si].len || memcmp(tg->ssid,cssid[si].s,cssid[si].len)) continue;
            macfmt(tg->bssid, bs);
            fprintf(stderr, "        %s %s\n", bs, atomic_load(&tg->solved)?"\xe2\x9c\x93":"\xe2\x9c\x97");
        }
    }

    free(ctgt); ctgt=NULL; n_ctgt=cap_ctgt=0; n_cssid=0;
    return solved > 0 ? 0 : 1;
}
