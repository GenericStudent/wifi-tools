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

/* ================================================================== */
/* little-endian / big-endian helpers                                 */
/* ================================================================== */
static inline uint16_t rd16le(const uint8_t *p){return (uint16_t)(p[0]|(p[1]<<8));}
static inline uint32_t rd32le(const uint8_t *p){return (uint32_t)(p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24));}
static inline uint16_t rd16be(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static inline uint32_t rd32be(const uint8_t *p){return (uint32_t)(((uint32_t)p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3]);}

/* ================================================================== */
/* link types                                                         */
/* ================================================================== */
enum { DLT_IEEE802_11 = 105, DLT_PRISM = 119, DLT_RADIOTAP = 127, DLT_PPI = 192 };

/* ================================================================== */
/* globals / options                                                  */
/* ================================================================== */
typedef struct {
    const char *passphrase;
    const char *ssids[64]; int n_ssids;
    uint8_t     pmk_cli[32]; int have_pmk_cli;
    const char *in_path;
    const char *out_path;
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
} opts_t;

static opts_t opt = {
    .threads = 0, .use_store = 1, .max_age_days = 90, .max_per_pair = 4,
    .act_purge_older_days = -1,
};

/* ================================================================== */
/* candidate PMK set (SSID -> PMK)                                    */
/* ================================================================== */
typedef struct { uint8_t ssid[32]; uint8_t ssid_len; uint8_t pmk[32]; uint8_t akm; int from_store; } cand_t;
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
/* radiotap / PPI / prism: strip to the 802.11 MPDU                   */
/* ================================================================== */
/* Returns offset of the 802.11 header within pkt, sets *fcs (1 if trailing FCS
 * present) and *flags_off (offset of radiotap Flags byte, or -1). */
static int l2_offset(int linktype, const uint8_t *pkt, uint32_t caplen,
                     int *fcs, int *flags_off)
{
    *fcs = 0; *flags_off = -1;
    if (linktype == DLT_IEEE802_11) return 0;
    if (linktype == DLT_RADIOTAP) {
        if (caplen < 8) return -1;
        uint16_t rtlen = rd16le(pkt + 2);
        if (rtlen > caplen) return -1;
        /* walk present bitmaps */
        size_t pres_off = 4; uint32_t present;
        int words = 0;
        do { present = rd32le(pkt + pres_off); pres_off += 4; words++; }
        while ((present & 0x80000000u) && pres_off + 4 <= rtlen && words < 16);
        /* first present word again for field decode */
        uint32_t p0 = rd32le(pkt + 4);
        size_t foff = pres_off;
        /* bit0 TSFT: align8 size8 */
        if (p0 & (1u << 0)) { foff = (foff + 7) & ~(size_t)7; foff += 8; }
        /* bit1 Flags: align1 size1 */
        if (p0 & (1u << 1)) {
            if (foff < rtlen) {
                *flags_off = (int)foff;
                if (pkt[foff] & 0x10) *fcs = 1;
            }
        }
        return (int)rtlen;
    }
    if (linktype == DLT_PPI) {
        if (caplen < 8) return -1;
        uint16_t len = rd16le(pkt + 2);
        if (len > caplen) return -1;
        return len;                      /* FCS unknown; assume none */
    }
    if (linktype == DLT_PRISM) {
        if (caplen < 4) return -1;
        /* prism header length at offset 4 (msgcode,msglen) - msglen is total */
        uint32_t msglen = rd32le(pkt + 4);
        if (msglen >= caplen || msglen < 8) return 144; /* common fixed size */
        return (int)msglen;
    }
    return -1;
}

/* ================================================================== */
/* 802.11 header parsing                                              */
/* ================================================================== */
typedef struct {
    int type, subtype, tods, fromds, protected_, order, qos;
    int tid, hdrlen;
    const uint8_t *a1, *a2, *a3, *a4;
} dot11_t;

static int parse_dot11(const uint8_t *f, uint32_t len, dot11_t *h)
{
    if (len < 24) return -1;
    memset(h, 0, sizeof(*h));
    uint8_t fc0 = f[0], fc1 = f[1];
    h->type = (fc0 >> 2) & 3; h->subtype = (fc0 >> 4) & 0xf;
    h->tods = fc1 & 1; h->fromds = (fc1 >> 1) & 1;
    h->protected_ = (fc1 >> 6) & 1; h->order = (fc1 >> 7) & 1;
    h->hdrlen = 24; h->a1 = f + 4; h->a2 = f + 10; h->a3 = f + 16;
    if (h->tods && h->fromds) { if (len < 30) return -1; h->a4 = f + 24; h->hdrlen = 30; }
    if (h->type == 2 && (h->subtype & 0x08)) {           /* QoS data */
        if ((uint32_t)h->hdrlen + 2 > len) return -1;
        h->qos = 1; h->tid = f[h->hdrlen] & 0x0f;
        h->hdrlen += 2;
        if (h->order) h->hdrlen += 4;                    /* HT control */
    }
    return 0;
}

/* ================================================================== */
/* management-frame SSID / RSN parsing                                */
/* ================================================================== */
static void parse_rsn(netinfo_t *ni, const uint8_t *ie, int len, int is_wpa1)
{
    /* RSN IE body (after id/len), or WPA IE body (after OUI+type) */
    int o = 0;
    if (len < 2) return;
    o += 2;                                              /* version */
    if (o + 4 > len) return;
    /* group cipher */
    ni->group = ie[o + 3]; o += 4;
    if (o + 2 > len) return;
    int pwc = rd16le(ie + o); o += 2;
    if (pwc >= 1 && o + 4 <= len) ni->pairwise = ie[o + 3];
    o += 4 * pwc;
    if (o + 2 > len) return;
    int akmc = rd16le(ie + o); o += 2;
    for (int i = 0; i < akmc && o + 4 <= len; i++, o += 4) {
        uint8_t t = ie[o + 3];
        if (t == 8 || t == 9) ni->sae = 1;               /* SAE */
        else ni->akm = t;
    }
    (void)is_wpa1;
}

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
            parse_rsn(ni, data, ln, 0);
        } else if (id == 221 && ln >= 4 && data[0]==0x00 && data[1]==0x50 &&
                   data[2]==0xf2 && data[3]==0x01) {     /* WPA1 vendor IE */
            parse_rsn(ni, data + 4, ln - 4, 1);
            if (ni->pairwise == 0) ni->pairwise = 2;     /* WPA1 default TKIP */
        }
        off += 2 + ln;
    }
    if (ni->ssid_len) add_cand_ssid(ni->ssid, ni->ssid_len);
}

/* ================================================================== */
/* EAPOL handshake handling (collection phase)                        */
/* ================================================================== */
static const uint8_t *find_eapol(const uint8_t *f, int hdrlen, uint32_t flen, uint32_t *elen)
{
    /* LLC/SNAP: aa aa 03 00 00 00 <ethertype(2)> */
    uint32_t o = hdrlen;
    if (o + 8 > flen) return NULL;
    if (!(f[o]==0xaa && f[o+1]==0xaa && f[o+2]==0x03 &&
          f[o+3]==0 && f[o+4]==0 && f[o+5]==0)) return NULL;
    uint16_t eth = rd16be(f + o + 6);
    if (eth != 0x888e) return NULL;
    *elen = flen - (o + 8);
    return f + o + 8;
}

/* Decode an EAPOL-Key frame during collection. */
static void handle_eapol(const dot11_t *h, const uint8_t *f, uint32_t flen,
                         uint8_t *scratch /* caller buffer >= flen */)
{
    uint32_t elen;
    const uint8_t *e = find_eapol(f, h->hdrlen, flen, &elen);
    if (!e || elen < 95) return;
    if (e[1] != 3) return;                               /* EAPOL type 3 = Key */
    uint32_t body = rd16be(e + 2);
    if (4 + body > elen) body = elen - 4;
    const uint8_t *k = e + 4;                            /* key descriptor */
    /* layout: type(1) keyinfo(2) keylen(2) replay(8) nonce(32) iv(16)
       rsc(8) id(8) mic(16) datalen(2) data(datalen) */
    uint16_t kinfo = rd16be(k + 1);
    int ver = kinfo & 0x07;
    int pairwise = (kinfo >> 3) & 1;
    int install = (kinfo >> 6) & 1;
    int ack = (kinfo >> 7) & 1;
    int mic = (kinfo >> 8) & 1;
    const uint8_t *nonce = k + 13;
    const uint8_t *key_iv = k + 45;
    const uint8_t *keymic = k + 77;
    uint16_t dlen = rd16be(k + 93);
    const uint8_t *kdata = k + 95;
    if (95u + dlen > body) dlen = (body > 95) ? body - 95 : 0;

    /* BSSID is the AP; for pairwise msgs ack=1 comes from AP */
    uint8_t bssid[6], sta[6];
    if (ack) { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); }   /* AP->STA */
    else     { memcpy(bssid, h->a1, 6); memcpy(sta, h->a2, 6); }   /* STA->AP */

    if (!pairwise) return;                               /* ignore group handshake here */

    hs_t *hs = hs_get(bssid, sta);
    if (!hs) return;
    hs->key_desc_ver = ver;

    if (ack && !mic) {                                   /* M1: ANonce */
        memcpy(hs->anonce, nonce, 32); hs->have_anonce = 1;
    } else if (!ack && mic && !install) {                /* M2 or M4 */
        if (dlen > 0) { memcpy(hs->snonce, nonce, 32); hs->have_snonce = 1; }
        /* capture MIC frame (prefer first MIC frame = M2) */
        if (!hs->have_mic) {
            size_t eapol_total = 4 + body;
            if (!hs->mic_frame) hs->mic_frame = malloc(eapol_total);
            memcpy(hs->mic_frame, e, eapol_total);
            hs->mic_len = eapol_total;
            memcpy(hs->mic, keymic, 16);
            /* zero MIC field in the stored copy */
            memset(hs->mic_frame + (keymic - e), 0, 16);
            hs->have_mic = 1;
        }
    } else if (ack && mic && install) {                  /* M3: ANonce + enc GTK */
        memcpy(hs->anonce, nonce, 32); hs->have_anonce = 1;
        if (dlen > 0 && !hs->have_m3) {
            hs->m3_keydata = malloc(dlen);
            memcpy(hs->m3_keydata, kdata, dlen);
            hs->m3_keydata_len = dlen;
            memcpy(hs->m3_key_iv, key_iv, 16);
            hs->m3_encrypted = (kinfo >> 12) & 1;        /* encrypted key data */
            hs->have_m3 = 1;
        }
    }
    (void)scratch;
}

/* ================================================================== */
/* GTK extraction from decrypted key data (RSN KDEs)                  */
/* ================================================================== */
static int extract_gtk(const uint8_t *kd, size_t len, uint8_t *idx,
                       uint8_t *gtk, uint8_t *gtk_len)
{
    size_t o = 0;
    while (o + 2 <= len) {
        uint8_t id = kd[o], l = kd[o + 1];
        if (o + 2 + l > len) break;
        if (id == 0xdd && l >= 6 && kd[o+2]==0x00 && kd[o+3]==0x0f &&
            kd[o+4]==0xac && kd[o+5]==0x01) {            /* GTK KDE */
            *idx = kd[o + 6] & 0x03;
            uint8_t klen = l - 6 - 2;                    /* minus OUI+type(4)? */
            /* KDE data: oui(3)+type(1)=4 then keyid(1)+reserved(1)+gtk */
            klen = (uint8_t)(l - 4 - 2);
            if (klen > 32) klen = 32;
            memcpy(gtk, kd + o + 8, klen);
            *gtk_len = klen;
            return 0;
        }
        if (id == 0) break;
        o += 2 + l;
    }
    return -1;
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
static int decrypt_mpdu(const dot11_t *h, const uint8_t *mpdu, uint32_t mlen,
                        uint8_t *pout, chunk_t *ck, int *ukey_i, int *gkey_i,
                        uint8_t *last_u, uint8_t *last_c);

/* identify (bssid,sta) for a data frame */
static void frame_bssid_sta(const dot11_t *h, uint8_t bssid[6], uint8_t sta[6])
{
    if (h->tods && !h->fromds) { memcpy(bssid, h->a1, 6); memcpy(sta, h->a2, 6); }
    else if (h->fromds && !h->tods) { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); }
    else if (!h->tods && !h->fromds) { memcpy(bssid, h->a3, 6); memcpy(sta, h->a2, 6); }
    else { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); } /* WDS best effort */
}

/* build CCMP AAD + nonce, then decrypt */
static int do_ccmp(const uint8_t tk[16], const dot11_t *h,
                   const uint8_t *mpdu, uint32_t mlen, uint8_t *out)
{
    /* cipher header = 8 bytes after 802.11 header */
    const uint8_t *ch = mpdu + h->hdrlen;
    const uint8_t *data = ch + 8;
    if ((uint32_t)h->hdrlen + 8 >= mlen) return -1;
    uint32_t dlen = mlen - h->hdrlen - 8;
    uint8_t pn[6] = { ch[0], ch[1], ch[4], ch[5], ch[6], ch[7] };  /* pn0..pn5 */

    uint8_t nonce[13];
    nonce[0] = (uint8_t)h->tid;                          /* priority; mgmt bit 0 */
    memcpy(nonce + 1, h->a2, 6);
    nonce[7]=pn[5]; nonce[8]=pn[4]; nonce[9]=pn[3]; nonce[10]=pn[2]; nonce[11]=pn[1]; nonce[12]=pn[0];

    uint8_t aad[32]; int al = 0;
    aad[0] = mpdu[0] & 0x8f; aad[1] = mpdu[1] & 0xc7; al = 2;
    memcpy(aad + al, h->a1, 6); al += 6;
    memcpy(aad + al, h->a2, 6); al += 6;
    memcpy(aad + al, h->a3, 6); al += 6;
    aad[al++] = mpdu[22] & 0x0f; aad[al++] = 0;          /* SC: frag kept, seq 0 */
    if (h->a4) { memcpy(aad + al, h->a4, 6); al += 6; }
    if (h->qos) { aad[al++] = (uint8_t)h->tid; aad[al++] = 0; }

    return wd_ccmp_decrypt(tk, nonce, aad, al, data, dlen, out) == 0 ? (int)(dlen - 8) : -1;
}

static int do_tkip(const uint8_t tk[16], const dot11_t *h,
                   const uint8_t *mpdu, uint32_t mlen, uint8_t *out)
{
    const uint8_t *ch = mpdu + h->hdrlen;
    if ((uint32_t)h->hdrlen + 8 >= mlen) return -1;
    uint32_t dlen = mlen - h->hdrlen - 8;
    uint8_t tsc[6] = { ch[2], ch[0], ch[4], ch[5], ch[6], ch[7] };
    if (wd_tkip_decrypt(tk, h->a2, tsc, ch + 8, dlen, out) != 0) return -1;
    /* returned length = dlen-4 (ICV removed); strip trailing 8-byte Michael MIC */
    int plen = (int)dlen - 4 - 8;
    return plen >= 0 ? plen : -1;
}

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

/* true if an 802.11 data payload (starting at the LLC/SNAP header) is an
 * RFC1042/SNAP-encapsulated IPv4 or IPv6 packet. */
static int payload_is_ip(const uint8_t *p, uint32_t len)
{
    if (len < 8) return 0;
    if (!(p[0]==0xaa && p[1]==0xaa && p[2]==0x03 && p[3]==0 && p[4]==0 && p[5]==0)) return 0;
    uint16_t et = (uint16_t)((p[6] << 8) | p[7]);
    return et == 0x0800 || et == 0x86dd;         /* IPv4 / IPv6 */
}

/* process one record into the chunk output */
static void process_record(chunk_t *ck, const rec_t *r)
{
    ck->n_total++;
    int fcs, flags_off;
    int l2 = l2_offset(r->linktype, r->pkt, r->caplen, &fcs, &flags_off);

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
        if (mlen >= 24 && parse_dot11(mpdu, mlen, &h) == 0) parsed = 1;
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
            if (flags_off >= 0 && flags_off < l2) fbuf[flags_off] &= ~0x10; /* FCS flag */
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
        if (cands[i].from_store) continue;
        wd_pbkdf2_pmk(opt.passphrase, cands[i].ssid, cands[i].ssid_len, cands[i].pmk);
    }
    return NULL;
}

static int run_decrypt(void);

int main(int argc, char **argv);

/* ---- CLI parsing ---- */
static void usage(FILE *o)
{
    fprintf(o,
"wifi-decrypt - decrypt WPA/WPA2-PSK captures with a known passphrase\n"
"\n"
"Usage: wifi-decrypt [options] <input.pcap|pcapng>\n"
"       wifi-decrypt --keys [--store PATH]        (list stored keys, no input)\n"
"\n"
"Key options:\n"
"  -p, --pass PHRASE     WiFi passphrase (SSID auto-detected from the capture)\n"
"  -s, --ssid SSID       add/restrict a candidate SSID (repeatable)\n"
"  -k, --pmk HEX         use a raw 32-byte PMK (64 hex chars) instead of -p\n"
"  -o, --out FILE        output pcap (default: <input>.dec.pcap)\n"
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

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        #define NEXT() (++i < argc ? argv[i] : (fprintf(stderr,"missing arg for %s\n",a),exit(2),(char*)0))
        if (!strcmp(a,"-p")||!strcmp(a,"--pass")) opt.passphrase = NEXT();
        else if (!strcmp(a,"-s")||!strcmp(a,"--ssid")) { if(opt.n_ssids<64) opt.ssids[opt.n_ssids++]=NEXT(); }
        else if (!strcmp(a,"-k")||!strcmp(a,"--pmk")) { if(hexparse(NEXT(),opt.pmk_cli,32)){fprintf(stderr,"bad PMK hex\n");return 2;} opt.have_pmk_cli=1; }
        else if (!strcmp(a,"-o")||!strcmp(a,"--out")) opt.out_path = NEXT();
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
        else if (!strcmp(a,"-h")||!strcmp(a,"--help")) { usage(stdout); return 0; }
        else if (a[0]=='-') { fprintf(stderr,"unknown option %s\n",a); return 2; }
        else opt.in_path = a;
        #undef NEXT
    }

    if (opt.threads <= 0) { long n = sysconf(_SC_NPROCESSORS_ONLN); opt.threads = n > 0 ? (int)n : 1; }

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
    if (did_action && !opt.in_path) {
        wd_store_save(&store, opt.dry_run); wd_store_free(&store); return 0;
    }

    if (!opt.in_path) { usage(stderr); return 2; }
    if (!opt.passphrase && !opt.have_pmk_cli && store.n_pmk == 0) {
        fprintf(stderr, "wifi-decrypt: no passphrase (-p), PMK (-k), or stored keys available\n");
        return 2;
    }
    int rc = run_decrypt();
    wd_store_free(&store);
    return rc;
}

/* collect SSIDs + handshakes (sequential), derive keys, then decrypt (parallel) */
static int run_decrypt(void)
{
    int fd = open(opt.in_path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "cannot open %s: %s\n", opt.in_path, strerror(errno)); return 1; }
    struct stat st; fstat(fd, &st);
    if (st.st_size <= 0) { fprintf(stderr, "empty file\n"); close(fd); return 1; }
    uint8_t *base = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) { fprintf(stderr, "mmap failed\n"); return 1; }

    static cap_t cap; g_cap = &cap;
    if (cap_open(&cap, base, st.st_size) != 0) {
        fprintf(stderr, "unrecognised capture format (not pcap/pcapng)\n");
        munmap(base, st.st_size); return 1;
    }

    /* explicit SSID candidates */
    for (int i = 0; i < opt.n_ssids; i++)
        add_cand_ssid((const uint8_t *)opt.ssids[i], (int)strlen(opt.ssids[i]));

    /* ---------- Pass 1: scan headers, collect SSIDs + handshakes ---------- */
    size_t start_off = cap.is_ng ? 0 : cap.data_off;
    iter_t it; iter_init(&it, &cap, start_off, 0);
    rec_t r;
    long total = 0, n_eapol = 0;
    uint8_t scratch[70000];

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
        int l2 = l2_offset(r.linktype, r.pkt, r.caplen, &fcs, &fo);
        if (l2 >= 0 && (uint32_t)l2 <= r.caplen) {
            const uint8_t *mpdu = r.pkt + l2;
            uint32_t mlen = r.caplen - l2;
            if (fcs && mlen >= 4) mlen -= 4;
            dot11_t h;
            if (mlen >= 24 && parse_dot11(mpdu, mlen, &h) == 0) {
                if (h.type == 0 && (h.subtype==8||h.subtype==5||h.subtype==0||h.subtype==2))
                    handle_mgmt_ssid(&h, mpdu, mlen);
                else if (h.type == 2) {
                    uint32_t el;
                    if (find_eapol(mpdu, h.hdrlen, mlen, &el)) { handle_eapol(&h, mpdu, mlen, scratch); n_eapol++; }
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
        for (int i = 0; i < n_cands; i++) if (!cands[i].from_store) { memcpy(cands[i].pmk, opt.pmk_cli, 32); cands[i].from_store = 1; }
        if (n_cands == 0) { /* no SSID seen; cannot bind PMK to SSID, but keep for MIC trial */
            memcpy(cands[0].pmk, opt.pmk_cli, 32); cands[0].ssid_len = 0; cands[0].from_store = 1; n_cands = 1;
        }
    }

    if (opt.passphrase) {
        atomic_store(&pbk_cursor, 0);
        int nt = opt.threads < n_cands ? opt.threads : n_cands;
        if (nt < 1) nt = 1;
        pthread_t th[64]; if (nt > 64) nt = 64;
        for (int i = 0; i < nt; i++) pthread_create(&th[i], NULL, pbk_worker, NULL);
        for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
    }

    /* record PMKs into the store for networks with a known SSID */
    if (opt.passphrase || opt.have_pmk_cli) {
        for (int i = 0; i < n_cands; i++)
            if (cands[i].ssid_len)
                wd_store_put_pmk(&store, cands[i].ssid, cands[i].ssid_len, cands[i].akm, cands[i].pmk);
    }

    /* ---------- derive session keys from handshakes ---------- */
    int matched_ssid = 0, hs_complete = 0, hs_verified = 0, saw_sae = 0;
    for (int i = 0; i < n_nets; i++) if (nets[i].sae) saw_sae = 1;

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
                if (extract_gtk(kd, kdlen, &idx, gtk, &glen) == 0 && glen) {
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

    /* ---------- open output ---------- */
    char outpath[4200];
    if (opt.out_path) snprintf(outpath, sizeof(outpath), "%s", opt.out_path);
    else snprintf(outpath, sizeof(outpath), "%s.dec.pcap", opt.in_path);
    FILE *of = fopen(outpath, "wb");
    if (!of) { fprintf(stderr, "cannot write %s: %s\n", outpath, strerror(errno)); munmap(base, st.st_size); return 1; }
    uint8_t gh[24];
    uint32_t magic = cap.nano ? 0xa1b23c4du : 0xa1b2c3d4u;
    memcpy(gh,&magic,4); uint16_t vmaj=2,vmin=4; memcpy(gh+4,&vmaj,2); memcpy(gh+6,&vmin,2);
    memset(gh+8,0,8); uint32_t snap=262144; memcpy(gh+16,&snap,4);
    uint32_t lt=g_out_linktype; memcpy(gh+20,&lt,4);
    fwrite(gh,1,24,of);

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
            if (chunks[i].out_len) fwrite(chunks[i].out, 1, chunks[i].out_len, of);
            tot+=chunks[i].n_total; prot+=chunks[i].n_protected;
            duni+=chunks[i].n_dec_uni; dgrp+=chunks[i].n_dec_grp;
            fail+=chunks[i].n_fail; pass+=chunks[i].n_pass; emit+=chunks[i].n_emit;
            for (int k = 0; k < n_ukeys; k++) if (ukeys[k].store_rec) ukeys[k].store_rec->decrypts += chunks[i].udec[k];
            for (int k = 0; k < n_gkeys; k++) if (gkeys[k].store_rec) gkeys[k].store_rec->decrypts += chunks[i].gdec[k];
            free(chunks[i].out); chunks[i].out = NULL;
        }
    }
    fclose(of);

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
    fprintf(stderr, "input : %s (%ld frames)\n", opt.in_path, total);
    fprintf(stderr, "output: %s\n", outpath);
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

    /* ---------- store maintenance + save ---------- */
    wd_store_cleanup(&store, opt.max_age_days, opt.max_per_pair);
    wd_store_save(&store, opt.dry_run);
    if (store.enabled)
        fprintf(stderr, "store: %u PMK, %u PTK, %u GTK (+%u new, %u expired)\n",
                store.n_pmk, store.n_ptk, store.n_gtk,
                store.added_pmk+store.added_ptk+store.added_gtk, store.expired);

    munmap(base, st.st_size);

    long decrypted = duni + dgrp;
    return decrypted > 0 ? 0 : 1;
}
