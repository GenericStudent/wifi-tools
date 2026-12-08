/* crypto.h - WPA/WPA2 key derivation and cipher primitives.
 *
 * Thin wrappers over OpenSSL libcrypto plus the bits OpenSSL does not ship
 * (TKIP key mixing, Michael MIC, IEEE CRC32). Everything here is pure/stateless
 * except where an EVP context is passed in, so it is safe to call from worker
 * threads once per-thread contexts are used for the per-frame ciphers.
 */
#ifndef WD_CRYPTO_H
#define WD_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* ---- key derivation ---- */

/* PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32). Returns 0 on success. */
int wd_pbkdf2_pmk(const char *pass, const uint8_t *ssid, size_t ssid_len,
                  uint8_t pmk[32]);

/* AKM selectors (802.11 "akm suite type"). */
enum { WD_AKM_PSK = 2, WD_AKM_PSK_SHA256 = 6 };

/* Derive the PTK from the PMK and the handshake nonces/addresses.
 * akm selects the PRF: PRF-512/SHA1 for PSK, KDF/SHA256 for PSK-SHA256.
 * ptk must hold 48 bytes (KCK16 | KEK16 | TK16). For TKIP the caller also
 * needs the two 8-byte Michael keys which live in ptk[32..47]; pass ptk_len
 * 64 and this fills 64 bytes for SHA1 (TKIP) or 48 otherwise. */
void wd_derive_ptk(const uint8_t pmk[32], int akm,
                   const uint8_t aa[6], const uint8_t spa[6],
                   const uint8_t anonce[32], const uint8_t snonce[32],
                   uint8_t *ptk, size_t ptk_len);

/* ---- EAPOL-Key MIC ---- */
enum { WD_KDV_V1_MD5 = 1, WD_KDV_V2_SHA1 = 2, WD_KDV_V3_CMAC = 3 };

/* Compute the EAPOL-Key MIC over the whole EAPOL frame (with the MIC field
 * already zeroed) using the KCK. key_desc_ver selects the algorithm. Writes 16
 * bytes to out (the MIC field is 16 bytes on the wire; only the first bytes are
 * significant for some algorithms but callers compare the full field). */
void wd_eapol_mic(int key_desc_ver, const uint8_t kck[16],
                  const uint8_t *eapol, size_t eapol_len, uint8_t out[16]);

/* ---- key unwrap (GTK from EAPOL Key Data) ---- */

/* AES Key Unwrap (RFC 3394). in_len must be a multiple of 8 and >= 24.
 * out receives in_len-8 bytes. Returns 0 on success (IV check passed). */
int wd_aes_unwrap(const uint8_t *kek, size_t kek_len,
                  const uint8_t *in, size_t in_len, uint8_t *out);

/* RC4 decrypt of the Key Data field for key-descriptor v1 (WPA1/TKIP).
 * The RC4 key is (KeyIV[16] || KEK[16]); the first 256 bytes of the RC4
 * keystream are discarded, per the spec. */
void wd_rc4_keydata(const uint8_t key_iv[16], const uint8_t kek[16],
                    const uint8_t *in, size_t len, uint8_t *out);

/* ---- per-frame ciphers ---- */

/* CCMP-128 decrypt+verify. Returns 0 and writes plaintext (data_len-8 bytes,
 * the trailing 8-byte MIC removed) on success, non-zero on MIC failure.
 * nonce is 13 bytes, aad is the constructed AAD, data is ciphertext||MIC. */
int wd_ccmp_decrypt(const uint8_t tk[16],
                    const uint8_t nonce[13],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t *out);

/* TKIP decrypt+verify of one MPDU payload (IV/ExtIV already parsed out).
 *   tk      : 16-byte temporal key
 *   ta      : transmitter address (6)
 *   tsc     : 48-bit packet number, tsc[0] = least significant
 *   in/len  : encrypted body = ciphertext(len-4) || ICV(4)
 *   out     : receives len-4 plaintext bytes
 * Returns 0 if the CRC32 ICV verifies, non-zero otherwise. */
int wd_tkip_decrypt(const uint8_t tk[16], const uint8_t ta[6],
                    const uint8_t tsc[6],
                    const uint8_t *in, size_t len, uint8_t *out);

/* IEEE 802.3 CRC32 (used for TKIP ICV). */
uint32_t wd_crc32(const uint8_t *data, size_t len);

/* Free this thread's cached cipher context. Call from a worker just before it
 * exits so repeated decrypt passes (e.g. one per file) don't leak a context
 * per thread. Safe to call when none was allocated. */
void wd_crypto_thread_cleanup(void);

#endif
