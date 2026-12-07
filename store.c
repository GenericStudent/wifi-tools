/* store.c - see store.h */
#define _GNU_SOURCE
#include "store.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <pwd.h>

static uint64_t now_sec(void) { return (uint64_t)time(NULL); }

/* ------------------------------------------------------------------ */
/* dynamic arrays                                                     */
/* ------------------------------------------------------------------ */
static void *ensure(void *base, uint32_t n, uint32_t *cap, size_t esz)
{
    if (n < *cap) return base;
    uint32_t nc = *cap ? *cap * 2 : 16;
    void *p = realloc(base, (size_t)nc * esz);
    *cap = nc;
    return p;
}

/* ------------------------------------------------------------------ */
/* init / path                                                        */
/* ------------------------------------------------------------------ */
void wd_store_init(wd_store *s, const char *path, int enabled)
{
    memset(s, 0, sizeof(*s));
    s->enabled = enabled;
    s->created = now_sec();
    if (path) {
        snprintf(s->path, sizeof(s->path), "%s", path);
    } else {
        const char *home = getenv("HOME");
        if (!home) { struct passwd *pw = getpwuid(getuid()); home = pw ? pw->pw_dir : "."; }
        snprintf(s->path, sizeof(s->path), "%s/.wifi-decrypt/keystore", home);
    }
}

/* ------------------------------------------------------------------ */
/* load                                                               */
/* ------------------------------------------------------------------ */
static void quarantine(const char *path, const char *why)
{
    char dst[4200];
    snprintf(dst, sizeof(dst), "%s.corrupt-%ld", path, (long)time(NULL));
    rename(path, dst);
    fprintf(stderr, "wifi-decrypt: key store %s (%s); moved to %s, starting fresh\n",
            path, why, dst);
}

void wd_store_load(wd_store *s)
{
    if (!s->enabled) return;
    int fd = open(s->path, O_RDONLY);
    if (fd < 0) return;                 /* fresh store */

    struct stat st;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < sizeof(wd_store_hdr)) {
        close(fd); return;
    }
    uint8_t *buf = malloc(st.st_size);
    if (!buf) { close(fd); return; }
    if (read(fd, buf, st.st_size) != st.st_size) { free(buf); close(fd); return; }
    close(fd);

    wd_store_hdr *h = (wd_store_hdr *)buf;
    if (h->magic != WD_STORE_MAGIC || h->version != WD_STORE_VERSION) {
        free(buf); quarantine(s->path, "bad magic/version"); return;
    }
    size_t off = sizeof(*h);
    size_t need = off + (size_t)h->n_net * sizeof(wd_net_rec)
                      + (size_t)h->n_pmk * sizeof(wd_pmk_rec)
                      + (size_t)h->n_ptk * sizeof(wd_ptk_rec)
                      + (size_t)h->n_gtk * sizeof(wd_gtk_rec)
                      + (size_t)h->n_hs  * sizeof(wd_hs_rec);
    if (need > (size_t)st.st_size) { free(buf); quarantine(s->path, "truncated"); return; }

    uint32_t crc = wd_crc32(buf + sizeof(*h), need - sizeof(*h));
    if (crc != h->body_crc) { free(buf); quarantine(s->path, "crc mismatch"); return; }

    s->existed = 1;
    s->created = h->created ? h->created : now_sec();

    s->cap_net = h->n_net ? h->n_net : 1; s->net = calloc(s->cap_net, sizeof(wd_net_rec));
    s->cap_pmk = h->n_pmk ? h->n_pmk : 1; s->pmk = calloc(s->cap_pmk, sizeof(wd_pmk_rec));
    s->cap_ptk = h->n_ptk ? h->n_ptk : 1; s->ptk = calloc(s->cap_ptk, sizeof(wd_ptk_rec));
    s->cap_gtk = h->n_gtk ? h->n_gtk : 1; s->gtk = calloc(s->cap_gtk, sizeof(wd_gtk_rec));
    s->cap_hs  = h->n_hs  ? h->n_hs  : 1; s->hs  = calloc(s->cap_hs,  sizeof(wd_hs_rec));

    memcpy(s->net, buf + off, (size_t)h->n_net * sizeof(wd_net_rec)); off += (size_t)h->n_net * sizeof(wd_net_rec); s->n_net = h->n_net;
    memcpy(s->pmk, buf + off, (size_t)h->n_pmk * sizeof(wd_pmk_rec)); off += (size_t)h->n_pmk * sizeof(wd_pmk_rec); s->n_pmk = h->n_pmk;
    memcpy(s->ptk, buf + off, (size_t)h->n_ptk * sizeof(wd_ptk_rec)); off += (size_t)h->n_ptk * sizeof(wd_ptk_rec); s->n_ptk = h->n_ptk;
    memcpy(s->gtk, buf + off, (size_t)h->n_gtk * sizeof(wd_gtk_rec)); off += (size_t)h->n_gtk * sizeof(wd_gtk_rec); s->n_gtk = h->n_gtk;
    memcpy(s->hs,  buf + off, (size_t)h->n_hs  * sizeof(wd_hs_rec));  s->n_hs  = h->n_hs;
    free(buf);
}

/* ------------------------------------------------------------------ */
/* upserts                                                            */
/* ------------------------------------------------------------------ */
wd_pmk_rec *wd_store_find_pmk(wd_store *s, const uint8_t *ssid, uint8_t ssid_len)
{
    for (uint32_t i = 0; i < s->n_pmk; i++)
        if (s->pmk[i].ssid_len == ssid_len && memcmp(s->pmk[i].ssid, ssid, ssid_len) == 0)
            return &s->pmk[i];
    return NULL;
}
wd_net_rec *wd_store_find_net(wd_store *s, const uint8_t bssid[6])
{
    for (uint32_t i = 0; i < s->n_net; i++)
        if (memcmp(s->net[i].bssid, bssid, 6) == 0) return &s->net[i];
    return NULL;
}

wd_pmk_rec *wd_store_put_pmk(wd_store *s, const uint8_t *ssid, uint8_t ssid_len,
                             uint8_t akm, const uint8_t pmk[32])
{
    wd_pmk_rec *r = wd_store_find_pmk(s, ssid, ssid_len);
    if (r) { r->akm = akm; return r; }
    s->pmk = ensure(s->pmk, s->n_pmk, &s->cap_pmk, sizeof(wd_pmk_rec));
    r = &s->pmk[s->n_pmk++];
    memset(r, 0, sizeof(*r));
    r->ssid_len = ssid_len; memcpy(r->ssid, ssid, ssid_len);
    r->akm = akm; memcpy(r->pmk, pmk, 32);
    r->created = r->last_used = now_sec();
    s->added_pmk++;
    return r;
}

wd_net_rec *wd_store_put_net(wd_store *s, const uint8_t bssid[6],
                             const uint8_t *ssid, uint8_t ssid_len,
                             uint8_t akm, uint8_t pairwise, uint8_t group)
{
    wd_net_rec *r = wd_store_find_net(s, bssid);
    if (!r) {
        s->net = ensure(s->net, s->n_net, &s->cap_net, sizeof(wd_net_rec));
        r = &s->net[s->n_net++];
        memset(r, 0, sizeof(*r));
        memcpy(r->bssid, bssid, 6);
        r->first_seen = now_sec();
    }
    if (ssid_len) { r->ssid_len = ssid_len; memcpy(r->ssid, ssid, ssid_len); }
    r->akm = akm; r->pairwise = pairwise; r->group = group;
    r->last_seen = now_sec();
    return r;
}

wd_ptk_rec *wd_store_put_ptk(wd_store *s, const uint8_t bssid[6],
                             const uint8_t sta[6], uint8_t akm, uint8_t cipher,
                             const uint8_t *kck, const uint8_t *kek,
                             const uint8_t *tk, uint8_t verified)
{
    for (uint32_t i = 0; i < s->n_ptk; i++) {
        wd_ptk_rec *r = &s->ptk[i];
        if (memcmp(r->bssid, bssid, 6) == 0 && memcmp(r->sta, sta, 6) == 0 &&
            memcmp(r->tk, tk, 32) == 0) {
            r->flags |= verified;
            r->last_used = now_sec();
            return r;                   /* identical key already stored */
        }
    }
    s->ptk = ensure(s->ptk, s->n_ptk, &s->cap_ptk, sizeof(wd_ptk_rec));
    wd_ptk_rec *r = &s->ptk[s->n_ptk++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, bssid, 6); memcpy(r->sta, sta, 6);
    r->akm = akm; r->cipher = cipher; r->flags = verified;
    memcpy(r->kck, kck, 16); memcpy(r->kek, kek, 16); memcpy(r->tk, tk, 32);
    r->created = r->last_used = now_sec();
    s->added_ptk++;
    return r;
}

wd_gtk_rec *wd_store_put_gtk(wd_store *s, const uint8_t bssid[6], uint8_t idx,
                             uint8_t cipher, const uint8_t *gtk, uint8_t gtk_len)
{
    for (uint32_t i = 0; i < s->n_gtk; i++) {
        wd_gtk_rec *r = &s->gtk[i];
        if (memcmp(r->bssid, bssid, 6) == 0 && r->key_idx == idx &&
            r->gtk_len == gtk_len && memcmp(r->gtk, gtk, gtk_len) == 0) {
            r->last_used = now_sec();
            return r;
        }
    }
    s->gtk = ensure(s->gtk, s->n_gtk, &s->cap_gtk, sizeof(wd_gtk_rec));
    wd_gtk_rec *r = &s->gtk[s->n_gtk++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, bssid, 6); r->key_idx = idx; r->cipher = cipher;
    memcpy(r->gtk, gtk, gtk_len); r->gtk_len = gtk_len;
    r->created = r->last_used = now_sec();
    s->added_gtk++;
    return r;
}

wd_hs_rec *wd_store_put_hs(wd_store *s, const uint8_t bssid[6], const uint8_t sta[6],
                           const uint8_t *ssid, uint8_t ssid_len,
                           uint8_t akm, uint8_t ver,
                           const uint8_t anonce[32], const uint8_t snonce[32],
                           const uint8_t mic[16],
                           const uint8_t *eapol, uint16_t eapol_len)
{
    if (eapol_len > WD_HS_EAPOL_MAX) return NULL;
    if (ssid_len > 32) ssid_len = 32;
    for (uint32_t i = 0; i < s->n_hs; i++) {
        wd_hs_rec *r = &s->hs[i];
        if (memcmp(r->bssid, bssid, 6) == 0 && memcmp(r->sta, sta, 6) == 0 &&
            memcmp(r->anonce, anonce, 32) == 0 && memcmp(r->snonce, snonce, 32) == 0) {
            if (ssid_len && !r->ssid_len) { r->ssid_len = ssid_len; memcpy(r->ssid, ssid, ssid_len); }
            r->last_seen = now_sec();
            return r;                   /* identical handshake already stored */
        }
    }
    s->hs = ensure(s->hs, s->n_hs, &s->cap_hs, sizeof(wd_hs_rec));
    wd_hs_rec *r = &s->hs[s->n_hs++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, bssid, 6); memcpy(r->sta, sta, 6);
    if (ssid_len) { r->ssid_len = ssid_len; memcpy(r->ssid, ssid, ssid_len); }
    r->akm = akm; r->ver = ver;
    memcpy(r->anonce, anonce, 32); memcpy(r->snonce, snonce, 32);
    memcpy(r->mic, mic, 16);
    r->eapol_len = eapol_len; memcpy(r->eapol, eapol, eapol_len);
    r->first_seen = r->last_seen = r->created = now_sec();
    s->added_hs++;
    return r;
}

/* ------------------------------------------------------------------ */
/* maintenance                                                        */
/* ------------------------------------------------------------------ */
static void del_ptk(wd_store *s, uint32_t i) { s->ptk[i] = s->ptk[--s->n_ptk]; }
static void del_gtk(wd_store *s, uint32_t i) { s->gtk[i] = s->gtk[--s->n_gtk]; }
static void del_pmk(wd_store *s, uint32_t i) { s->pmk[i] = s->pmk[--s->n_pmk]; }
static void del_net(wd_store *s, uint32_t i) { s->net[i] = s->net[--s->n_net]; }
static void del_hs (wd_store *s, uint32_t i) { s->hs[i]  = s->hs[--s->n_hs];  }

uint32_t wd_store_cleanup(wd_store *s, int max_age_days, int max_per_pair)
{
    uint32_t removed = 0;
    uint64_t now = now_sec();
    uint64_t age = (uint64_t)max_age_days * 86400;

    /* drop solved handshakes: once the PMK is stored the raw HS is redundant.
     * Unsolved handshakes are kept indefinitely so --crack can retry them. */
    for (uint32_t i = 0; i < s->n_hs; ) {
        if (s->hs[i].flags & WD_HS_SOLVED) { del_hs(s, i); removed++; }
        else i++;
    }

    /* expire stale session keys (PMKs never auto-expire) */
    for (uint32_t i = 0; i < s->n_ptk; ) {
        if (max_age_days >= 0 && now > s->ptk[i].last_used + age) { del_ptk(s, i); removed++; s->expired++; }
        else i++;
    }
    for (uint32_t i = 0; i < s->n_gtk; ) {
        if (max_age_days >= 0 && now > s->gtk[i].last_used + age) { del_gtk(s, i); removed++; s->expired++; }
        else i++;
    }

    /* cap per (bssid,sta): keep highest decrypts, then most recent */
    if (max_per_pair > 0) {
        for (uint32_t i = 0; i < s->n_ptk; i++) {
            uint32_t count = 0;
            for (uint32_t j = 0; j < s->n_ptk; j++)
                if (memcmp(s->ptk[j].bssid, s->ptk[i].bssid, 6) == 0 &&
                    memcmp(s->ptk[j].sta, s->ptk[i].sta, 6) == 0) count++;
            if (count <= (uint32_t)max_per_pair) continue;
            /* find the worst record for this pair and drop it */
            uint32_t worst = i; int found = 0;
            for (uint32_t j = 0; j < s->n_ptk; j++) {
                if (memcmp(s->ptk[j].bssid, s->ptk[i].bssid, 6) ||
                    memcmp(s->ptk[j].sta, s->ptk[i].sta, 6)) continue;
                if (!found || s->ptk[j].decrypts < s->ptk[worst].decrypts ||
                    (s->ptk[j].decrypts == s->ptk[worst].decrypts &&
                     s->ptk[j].last_used < s->ptk[worst].last_used)) {
                    worst = j; found = 1;
                }
            }
            del_ptk(s, worst); removed++; s->expired++; i = (uint32_t)-1; /* restart */
        }
    }
    return removed;
}

uint32_t wd_store_purge_unused(wd_store *s)
{
    uint32_t r = 0;
    for (uint32_t i = 0; i < s->n_ptk; ) if (s->ptk[i].decrypts == 0) { del_ptk(s, i); r++; } else i++;
    for (uint32_t i = 0; i < s->n_gtk; ) if (s->gtk[i].decrypts == 0) { del_gtk(s, i); r++; } else i++;
    for (uint32_t i = 0; i < s->n_pmk; ) if (s->pmk[i].decrypts == 0) { del_pmk(s, i); r++; } else i++;
    return r;
}

uint32_t wd_store_purge_older(wd_store *s, int days)
{
    uint32_t r = 0; uint64_t cut = now_sec() - (uint64_t)days * 86400;
    for (uint32_t i = 0; i < s->n_ptk; ) if (s->ptk[i].last_used < cut) { del_ptk(s, i); r++; } else i++;
    for (uint32_t i = 0; i < s->n_gtk; ) if (s->gtk[i].last_used < cut) { del_gtk(s, i); r++; } else i++;
    for (uint32_t i = 0; i < s->n_pmk; ) if (s->pmk[i].last_used < cut) { del_pmk(s, i); r++; } else i++;
    return r;
}

static int mac_parse(const char *str, uint8_t out[6])
{
    unsigned v[6];
    if (sscanf(str, "%x:%x:%x:%x:%x:%x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
    return 0;
}

uint32_t wd_store_forget(wd_store *s, const char *match)
{
    uint32_t r = 0;
    uint8_t mac[6];
    int is_mac = mac_parse(match, mac) == 0;
    size_t mlen = strlen(match);

    /* collect bssids matching this ssid for cascading to ptk/gtk */
    for (uint32_t i = 0; i < s->n_pmk; ) {
        if (!is_mac && s->pmk[i].ssid_len == mlen && memcmp(s->pmk[i].ssid, match, mlen) == 0)
            { del_pmk(s, i); r++; } else i++;
    }
    for (uint32_t i = 0; i < s->n_net; ) {
        int hit = (is_mac && memcmp(s->net[i].bssid, mac, 6) == 0) ||
                  (!is_mac && s->net[i].ssid_len == mlen && memcmp(s->net[i].ssid, match, mlen) == 0);
        if (hit) { del_net(s, i); r++; } else i++;
    }
    for (uint32_t i = 0; i < s->n_hs; ) {
        int hit = (is_mac && (memcmp(s->hs[i].bssid, mac, 6) == 0 || memcmp(s->hs[i].sta, mac, 6) == 0)) ||
                  (!is_mac && s->hs[i].ssid_len == mlen && memcmp(s->hs[i].ssid, match, mlen) == 0);
        if (hit) { del_hs(s, i); r++; } else i++;
    }
    if (is_mac) {
        for (uint32_t i = 0; i < s->n_ptk; ) {
            if (memcmp(s->ptk[i].bssid, mac, 6) == 0 || memcmp(s->ptk[i].sta, mac, 6) == 0)
                { del_ptk(s, i); r++; } else i++;
        }
        for (uint32_t i = 0; i < s->n_gtk; )
            if (memcmp(s->gtk[i].bssid, mac, 6) == 0) { del_gtk(s, i); r++; } else i++;
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* save                                                               */
/* ------------------------------------------------------------------ */
static int mkparents(const char *path)
{
    char tmp[4096]; snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++)
        if (*p == '/') { *p = 0; mkdir(tmp, 0700); *p = '/'; }
    return 0;
}

int wd_store_save(wd_store *s, int dry_run)
{
    if (!s->enabled || dry_run) return 0;
    mkparents(s->path);

    char tmp[4200];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", s->path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { fprintf(stderr, "wifi-decrypt: cannot write key store %s: %s\n", tmp, strerror(errno)); return -1; }
    flock(fd, LOCK_EX);

    size_t body = (size_t)s->n_net * sizeof(wd_net_rec) + (size_t)s->n_pmk * sizeof(wd_pmk_rec)
                + (size_t)s->n_ptk * sizeof(wd_ptk_rec) + (size_t)s->n_gtk * sizeof(wd_gtk_rec)
                + (size_t)s->n_hs  * sizeof(wd_hs_rec);
    uint8_t *buf = malloc(body ? body : 1);
    size_t off = 0;
    memcpy(buf + off, s->net, (size_t)s->n_net * sizeof(wd_net_rec)); off += (size_t)s->n_net * sizeof(wd_net_rec);
    memcpy(buf + off, s->pmk, (size_t)s->n_pmk * sizeof(wd_pmk_rec)); off += (size_t)s->n_pmk * sizeof(wd_pmk_rec);
    memcpy(buf + off, s->ptk, (size_t)s->n_ptk * sizeof(wd_ptk_rec)); off += (size_t)s->n_ptk * sizeof(wd_ptk_rec);
    memcpy(buf + off, s->gtk, (size_t)s->n_gtk * sizeof(wd_gtk_rec)); off += (size_t)s->n_gtk * sizeof(wd_gtk_rec);
    memcpy(buf + off, s->hs,  (size_t)s->n_hs  * sizeof(wd_hs_rec));

    wd_store_hdr h;
    memset(&h, 0, sizeof(h));
    h.magic = WD_STORE_MAGIC; h.version = WD_STORE_VERSION;
    h.n_net = s->n_net; h.n_pmk = s->n_pmk; h.n_ptk = s->n_ptk; h.n_gtk = s->n_gtk;
    h.n_hs = s->n_hs;
    h.created = s->created; h.updated = now_sec();
    h.body_crc = wd_crc32(buf, body);

    int ok = (write(fd, &h, sizeof(h)) == (ssize_t)sizeof(h)) &&
             (body == 0 || write(fd, buf, body) == (ssize_t)body);
    free(buf);
    fsync(fd);
    flock(fd, LOCK_UN);
    close(fd);
    if (!ok || rename(tmp, s->path) != 0) {
        unlink(tmp);
        fprintf(stderr, "wifi-decrypt: failed to save key store\n");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* --keys listing                                                     */
/* ------------------------------------------------------------------ */
static const char *cipher_name(uint8_t c)
{
    switch (c) { case 2: return "TKIP"; case 4: return "CCMP"; case 8: return "GCMP";
                 case 1: return "WEP40"; case 5: return "WEP104"; default: return "?"; }
}
static void macstr(const uint8_t m[6], char *o) { sprintf(o, "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); }
static void keyhex(const uint8_t *k, int n, char *o) { for (int i=0;i<n;i++) sprintf(o+2*i, "%02x", k[i]); }
static void timestr(uint64_t t, char *o) { if (!t) { strcpy(o,"-"); return; } time_t tt=(time_t)t; struct tm tm; localtime_r(&tt,&tm); strftime(o,32,"%Y-%m-%d %H:%M",&tm); }

typedef struct { int type; uint64_t dec; void *rec; } krow;
static int krow_cmp(const void *a, const void *b)
{
    uint64_t x = ((const krow*)a)->dec, y = ((const krow*)b)->dec;
    return x < y ? 1 : x > y ? -1 : 0;
}

void wd_store_print(wd_store *s, int csv)
{
    uint32_t n = s->n_pmk + s->n_ptk + s->n_gtk;
    krow *rows = malloc(sizeof(krow) * (n ? n : 1));
    uint32_t k = 0;
    for (uint32_t i = 0; i < s->n_pmk; i++) rows[k++] = (krow){0, s->pmk[i].decrypts, &s->pmk[i]};
    for (uint32_t i = 0; i < s->n_ptk; i++) rows[k++] = (krow){1, s->ptk[i].decrypts, &s->ptk[i]};
    for (uint32_t i = 0; i < s->n_gtk; i++) rows[k++] = (krow){2, s->gtk[i].decrypts, &s->gtk[i]};
    qsort(rows, n, sizeof(krow), krow_cmp);

    if (csv) printf("type,ssid,bssid,sta,cipher,decrypts,last_used,key\n");
    else printf("%-4s %-20s %-17s %-17s %-6s %10s  %-16s  %s\n",
                "TYPE","SSID","BSSID","STA","CIPHER","DECRYPTS","LAST USED","KEY");

    char bs[18], ss[18], ks[65], ts[32], ssid[33];
    for (uint32_t i = 0; i < n; i++) {
        if (rows[i].type == 0) {
            wd_pmk_rec *r = rows[i].rec;
            memcpy(ssid, r->ssid, r->ssid_len); ssid[r->ssid_len] = 0;
            keyhex(r->pmk, 32, ks); timestr(r->last_used, ts);
            if (csv) printf("PMK,%s,,,,%llu,%llu,%s\n", ssid, (unsigned long long)r->decrypts, (unsigned long long)r->last_used, ks);
            else printf("%-4s %-20s %-17s %-17s %-6s %10llu  %-16s  %s\n","PMK",ssid,"-","-","-",(unsigned long long)r->decrypts,ts,ks);
        } else if (rows[i].type == 1) {
            wd_ptk_rec *r = rows[i].rec;
            macstr(r->bssid, bs); macstr(r->sta, ss); keyhex(r->tk, 16, ks); timestr(r->last_used, ts);
            if (csv) printf("PTK,,%s,%s,%s,%llu,%llu,%s\n", bs, ss, cipher_name(r->cipher), (unsigned long long)r->decrypts, (unsigned long long)r->last_used, ks);
            else printf("%-4s %-20s %-17s %-17s %-6s %10llu  %-16s  %s\n","PTK","-",bs,ss,cipher_name(r->cipher),(unsigned long long)r->decrypts,ts,ks);
        } else {
            wd_gtk_rec *r = rows[i].rec;
            macstr(r->bssid, bs); keyhex(r->gtk, r->gtk_len, ks); timestr(r->last_used, ts);
            char idx[8]; sprintf(idx, "idx%u", r->key_idx);
            if (csv) printf("GTK,,%s,%s,%s,%llu,%llu,%s\n", bs, idx, cipher_name(r->cipher), (unsigned long long)r->decrypts, (unsigned long long)r->last_used, ks);
            else printf("%-4s %-20s %-17s %-17s %-6s %10llu  %-16s  %s\n","GTK","-",bs,idx,cipher_name(r->cipher),(unsigned long long)r->decrypts,ts,ks);
        }
    }
    free(rows);

    /* captured handshakes awaiting a crack */
    if (s->n_hs) {
        if (!csv) {
            printf("\nhandshakes (wifi-decrypt --crack):\n");
            printf("%-20s %-17s %-17s %-8s %10s  %s\n","SSID","BSSID","STA","STATUS","TRIES","LAST SEEN");
        }
        for (uint32_t i = 0; i < s->n_hs; i++) {
            wd_hs_rec *r = &s->hs[i];
            macstr(r->bssid, bs); macstr(r->sta, ss); timestr(r->last_seen, ts);
            memcpy(ssid, r->ssid, r->ssid_len); ssid[r->ssid_len] = 0;
            const char *st = (r->flags & WD_HS_SOLVED) ? "solved" : "pending";
            if (csv) printf("HS,%s,%s,%s,%s,%llu,%llu,\n", ssid, bs, ss, st, (unsigned long long)r->tries, (unsigned long long)r->last_seen);
            else printf("%-20s %-17s %-17s %-8s %10llu  %s\n", r->ssid_len?ssid:"<hidden>", bs, ss, st, (unsigned long long)r->tries, ts);
        }
    }
}

void wd_store_free(wd_store *s)
{
    free(s->net); free(s->pmk); free(s->ptk); free(s->gtk); free(s->hs);
    memset(s, 0, sizeof(*s));
}
