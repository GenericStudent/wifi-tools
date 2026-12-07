/* store.h - persistent binary key store.
 *
 * Holds PMKs (per SSID), PTKs (per BSSID+STA) and GTKs (per BSSID+key index)
 * so that later captures can be decrypted opportunistically without the
 * passphrase or a fresh handshake. Fixed-size little-endian records; the whole
 * body is CRC32-checked. See the plan for the rationale.
 */
#ifndef WD_STORE_H
#define WD_STORE_H

#include <stdint.h>
#include <stddef.h>

#define WD_STORE_MAGIC 0x534B4457u  /* "WDKS" little-endian */
#define WD_STORE_VERSION 1

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint32_t n_net;
    uint32_t n_pmk;
    uint32_t n_ptk;
    uint32_t n_gtk;
    uint64_t created;      /* unix time first created */
    uint64_t updated;      /* unix time last written */
    uint32_t body_crc;     /* crc32 over all records */
    uint8_t  pad[28];
} wd_store_hdr;            /* 64 bytes */

typedef struct {
    uint8_t  bssid[6];
    uint8_t  ssid_len;
    uint8_t  ssid[32];
    uint8_t  akm;
    uint8_t  pairwise;     /* cipher suite type */
    uint8_t  group;
    uint8_t  pad[3];
    uint64_t first_seen;
    uint64_t last_seen;
} wd_net_rec;              /* 64 bytes */

typedef struct {
    uint8_t  ssid_len;
    uint8_t  ssid[32];
    uint8_t  akm;
    uint8_t  pad[2];
    uint8_t  pmk[32];
    uint64_t decrypts;
    uint64_t created;
    uint64_t last_used;
} wd_pmk_rec;              /* 96 bytes */

typedef struct {
    uint8_t  bssid[6];
    uint8_t  sta[6];
    uint8_t  akm;
    uint8_t  cipher;       /* pairwise cipher the TK is for */
    uint8_t  flags;        /* bit0: verified by handshake MIC */
    uint8_t  pad;
    uint8_t  kck[16];
    uint8_t  kek[16];
    uint8_t  tk[32];       /* 16 (CCMP) or 16+8+8 (TKIP TK + Michael keys) */
    uint64_t decrypts;
    uint64_t cap_first;    /* capture timestamp range, microseconds */
    uint64_t cap_last;
    uint64_t created;
    uint64_t last_used;
} wd_ptk_rec;             /* 128 bytes */

typedef struct {
    uint8_t  bssid[6];
    uint8_t  key_idx;
    uint8_t  cipher;
    uint8_t  gtk[32];
    uint8_t  gtk_len;
    uint8_t  pad[3];
    uint64_t decrypts;
    uint64_t cap_first;
    uint64_t cap_last;
    uint64_t created;
    uint64_t last_used;
} wd_gtk_rec;             /* 80 bytes */
#pragma pack(pop)

typedef struct {
    char     path[4096];
    int      enabled;
    int      existed;
    uint64_t created;

    wd_net_rec *net; uint32_t n_net, cap_net;
    wd_pmk_rec *pmk; uint32_t n_pmk, cap_pmk;
    wd_ptk_rec *ptk; uint32_t n_ptk, cap_ptk;
    wd_gtk_rec *gtk; uint32_t n_gtk, cap_gtk;

    /* bookkeeping for the end-of-run summary */
    uint32_t added_pmk, added_ptk, added_gtk, merged, expired;
} wd_store;

/* Resolve the default path (~/.wifi-decrypt/keystore) when path is NULL. */
void wd_store_init(wd_store *s, const char *path, int enabled);

/* Load the store from disk if present. On CRC/version mismatch the file is
 * renamed <path>.corrupt-<time> and an empty store is returned (prints a
 * warning). Safe to call on a non-existent file. */
void wd_store_load(wd_store *s);

/* Upserts (merge by identity; on key-byte match, counters/timestamps merge). */
wd_pmk_rec *wd_store_put_pmk(wd_store *s, const uint8_t *ssid, uint8_t ssid_len,
                             uint8_t akm, const uint8_t pmk[32]);
wd_net_rec *wd_store_put_net(wd_store *s, const uint8_t bssid[6],
                             const uint8_t *ssid, uint8_t ssid_len,
                             uint8_t akm, uint8_t pairwise, uint8_t group);
wd_ptk_rec *wd_store_put_ptk(wd_store *s, const uint8_t bssid[6],
                             const uint8_t sta[6], uint8_t akm, uint8_t cipher,
                             const uint8_t *kck, const uint8_t *kek,
                             const uint8_t *tk, uint8_t verified);
wd_gtk_rec *wd_store_put_gtk(wd_store *s, const uint8_t bssid[6], uint8_t idx,
                             uint8_t cipher, const uint8_t *gtk, uint8_t gtk_len);

/* Lookups. Return NULL if absent. */
wd_pmk_rec *wd_store_find_pmk(wd_store *s, const uint8_t *ssid, uint8_t ssid_len);
wd_net_rec *wd_store_find_net(wd_store *s, const uint8_t bssid[6]);

/* Maintenance. max_age_days==0 means "expire all session keys immediately".
 * Returns number of records removed; updates s->expired/merged. */
uint32_t wd_store_cleanup(wd_store *s, int max_age_days, int max_per_pair);
uint32_t wd_store_purge_unused(wd_store *s);
uint32_t wd_store_purge_older(wd_store *s, int days);
uint32_t wd_store_forget(wd_store *s, const char *match); /* ssid / bssid / sta */

/* Save atomically (temp + fsync + rename, flock held). No-op if !enabled or
 * dry_run. Returns 0 on success. */
int wd_store_save(wd_store *s, int dry_run);

/* --keys: print all keys sorted by decrypt count desc. csv!=0 -> CSV. */
void wd_store_print(wd_store *s, int csv);

void wd_store_free(wd_store *s);

#endif
