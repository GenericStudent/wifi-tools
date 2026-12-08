/* crack.h - candidate-passphrase generation for wifi-decrypt --crack.
 *
 * Three pieces:
 *   - wd_rule_apply: apply one hashcat-style rule line to a word.
 *   - wd_mask_*:     a mask / brute-force generator (?l ?u ?d ?s ?a ?b + ?1..?4).
 *   - wd_candgen_*:  a thread-safe pipeline that streams candidates from, in
 *                    order, built-in patterns, plain wordlists, rule-mangled
 *                    wordlists, then a mask. Verification lives in the caller.
 *
 * Depends only on libc + pthreads.
 */
#ifndef WD_CRACK_H
#define WD_CRACK_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <pthread.h>

/* Apply one rule line (a sequence of hashcat rule functions) to `in`, writing
 * the result to out[outsz]. Returns 1 on success, 0 if the rule uses an
 * unsupported function or the result does not fit (the candidate is skipped).
 * Supported: : l u c C t TN r d pN f { } $X ^X [ ] DN iNX oNX sXY @X zN ZN q
 *             k K *NM   (N is a hashcat position: 0-9 then A-Z). */
int wd_rule_apply(const char *rule, const char *in, char *out, size_t outsz);

/* Percent-decode `in` into out[outsz] (e.g. "spud3%20" -> "spud3 ", "%25"->"%").
 * A lone '%' or a malformed %XX is copied through literally. Returns the output
 * length, or -1 if it would not fit. */
int wd_url_decode(const char *in, char *out, size_t outsz);

/* Mask generator. Positions are ?l ?u ?d ?s ?a ?b ?1..?4 or literal chars;
 * ?? is a literal '?'. cs[0..3] are the custom charsets for ?1..?4 (may be
 * NULL if unused). */
typedef struct {
    int         npos;
    char       *set[64];
    int         setlen[64];
    int         idx[64];
    int         done;
} wd_mask;
int  wd_mask_init(wd_mask *m, const char *mask, const char *const cs[4]);
int  wd_mask_next(wd_mask *m, char *out, size_t outsz);   /* 1 if produced */
void wd_mask_free(wd_mask *m);

/* Total number of strings a mask enumerates (product of its position charset
 * sizes), saturating at UINT64_MAX. 0 if the mask is invalid. */
uint64_t wd_mask_count(const char *mask, const char *const cs[4]);

/* Candidate pipeline. Set the config fields, call wd_candgen_start, then pull
 * batches with wd_candgen_next until it returns 0. Thread-safe. Only
 * candidates 8..63 bytes long (valid WPA passphrases) are produced. */
typedef struct {
    /* config (set before start) */
    int          use_patterns;
    char       **files;  int nfiles;    /* wordlist file paths */
    char       **rules;  int nrules;    /* rule lines (optional) */
    const char  *mask;                  /* mask string or NULL */
    const char  *cs[4];                 /* custom charsets for ?1..?4 */
    int          url_decode;            /* percent-decode wordlist entries */

    /* internal state */
    int          phase;
    size_t       pat_idx;
    int          file_i;  FILE *fp;
    int          rfile_i; FILE *rfp; char rword[256]; int rword_valid; int rule_i;
    wd_mask      mask_st; int mask_ready;
    pthread_mutex_t lock; int lock_init;
    uint64_t     produced;
} wd_candgen;

void     wd_candgen_start(wd_candgen *g);
int      wd_candgen_next(wd_candgen *g, char (*out)[64], int max);
void     wd_candgen_free(wd_candgen *g);

/* Built-in common Wi-Fi passphrases, most probable first. */
extern const char *const wd_patterns[];
extern const int         wd_n_patterns;

#endif
