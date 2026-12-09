/* dot11.h - shared 802.11 / radiotap parsing and frame-level cipher helpers.
 *
 * Pure, stateless helpers used by both wifi-decrypt (offline) and
 * wifi-collector (live). All crypto goes through crypto.h, so these are safe to
 * call from worker threads (the per-frame ciphers use crypto.c's thread-local
 * EVP context).
 */
#ifndef WD_DOT11_H
#define WD_DOT11_H

#include <stdint.h>
#include <stddef.h>

/* ---- byte readers ---- */
static inline uint16_t rd16le(const uint8_t *p){return (uint16_t)(p[0]|(p[1]<<8));}
static inline uint32_t rd32le(const uint8_t *p){return (uint32_t)(p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24));}
static inline uint16_t rd16be(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static inline uint32_t rd32be(const uint8_t *p){return (uint32_t)(((uint32_t)p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3]);}

/* ---- link types (libpcap DLT values) ---- */
enum { DLT_IEEE802_11 = 105, DLT_PRISM = 119, DLT_RADIOTAP = 127, DLT_PPI = 192 };

/* ---- AKM / cipher suite types (802.11 selector 00-0F-AC) ---- */
enum { WD_CIPHER_TKIP = 2, WD_CIPHER_CCMP = 4, WD_CIPHER_GCMP = 8 };

/* ---- parsed 802.11 MAC header ---- */
typedef struct {
    int type, subtype, tods, fromds, protected_, order, qos;
    int tid, hdrlen;
    const uint8_t *a1, *a2, *a3, *a4;
} dot11_t;

/* Parse the 802.11 header at f (len bytes). Returns 0 on success. */
int dot11_parse(const uint8_t *f, uint32_t len, dot11_t *h);

/* Offset of the 802.11 MPDU within a captured link-layer frame of the given
 * link type. Sets *fcs=1 if a trailing 4-byte FCS is present, and *flags_off to
 * the offset of the radiotap Flags byte (or -1). Returns -1 if unparseable. */
int dot11_l2_offset(int linktype, const uint8_t *pkt, uint32_t caplen,
                    int *fcs, int *flags_off);

/* If the link-layer header carries a channel/frequency (radiotap Channel or
 * XChannel field), return it in MHz; otherwise 0. */
int dot11_radiotap_freq(int linktype, const uint8_t *pkt, uint32_t caplen);

/* Clear the "FCS present" flag in a link-layer header (radiotap / PPI) after the
 * trailing FCS has been stripped, so a dissector doesn't chop payload as an FCS.
 * Writes `pkt` in place; a no-op for link types without such a flag. */
void dot11_clear_fcs_flag(int linktype, uint8_t *pkt, uint32_t caplen);

/* For a data frame, resolve the AP (BSSID) and station (STA) addresses. */
void dot11_bssid_sta(const dot11_t *h, uint8_t bssid[6], uint8_t sta[6]);

/* True if a data payload (starting at LLC/SNAP) is an RFC1042 IPv4/IPv6 packet. */
int dot11_payload_is_ip(const uint8_t *p, uint32_t len);

/* ---- RSN / WPA information element ---- */
typedef struct { uint8_t akm, pairwise, group; int sae; } rsn_info_t;
/* Parse an RSN IE body (is_wpa1=0) or WPA1 vendor IE body (is_wpa1=1). */
void dot11_parse_rsn(rsn_info_t *out, const uint8_t *ie, int len, int is_wpa1);

/* ---- EAPOL ---- */
/* Locate the EAPOL payload after the LLC/SNAP header of a data frame. Returns a
 * pointer to the EAPOL packet (version byte) and sets *elen, or NULL. */
const uint8_t *dot11_find_eapol(const uint8_t *f, int hdrlen, uint32_t flen, uint32_t *elen);

/* Parsed EAPOL-Key frame. Pointers alias into the input frame. */
typedef struct {
    int valid;
    int ver;                 /* key descriptor version 1/2/3 */
    int pairwise, install, ack, mic, secure, encrypted;
    const uint8_t *nonce;    /* 32 bytes */
    const uint8_t *key_iv;   /* 16 bytes */
    const uint8_t *mic_field;/* 16 bytes (the MIC on the wire) */
    const uint8_t *keydata; uint16_t keydata_len;
    const uint8_t *eapol; size_t eapol_len;  /* whole EAPOL packet, for the MIC */
    size_t mic_offset;       /* offset of mic_field within eapol */
} eapol_key_t;

/* Parse the EAPOL-Key frame found at the data payload. Returns 0 on success. */
int dot11_parse_eapol(const uint8_t *f, int hdrlen, uint32_t flen, eapol_key_t *out);

/* Extract a GTK from decrypted EAPOL key data (RSN GTK KDE). Returns 0 ok. */
int dot11_extract_gtk(const uint8_t *kd, size_t len, uint8_t *idx,
                      uint8_t *gtk, uint8_t *gtk_len);

/* ---- frame-level decryption ----
 * Decrypt one protected data MPDU (mpdu/mlen, FCS already removed) and write the
 * plaintext payload (starting at LLC/SNAP) to out. Return payload length or -1.
 * tk is the 16-byte temporal key (first 16 of the PTK TK / GTK). */
int dot11_ccmp_decrypt(const uint8_t tk[16], const dot11_t *h,
                       const uint8_t *mpdu, uint32_t mlen, uint8_t *out);
int dot11_tkip_decrypt(const uint8_t tk[16], const dot11_t *h,
                       const uint8_t *mpdu, uint32_t mlen, uint8_t *out);

#endif
