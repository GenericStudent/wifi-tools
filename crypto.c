/* crypto.c - see crypto.h */
#include "crypto.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/cmac.h>
#include <openssl/rc4.h>

/* ------------------------------------------------------------------ */
/* PBKDF2                                                             */
/* ------------------------------------------------------------------ */
int wd_pbkdf2_pmk(const char *pass, const uint8_t *ssid, size_t ssid_len,
                  uint8_t pmk[32])
{
    return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), ssid, (int)ssid_len,
                             4096, EVP_sha1(), 32, pmk) == 1 ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* PTK derivation                                                    */
/* ------------------------------------------------------------------ */

/* IEEE 802.11 PRF using HMAC-SHA1. Produces `bits` bits of output. */
static void prf_sha1(const uint8_t *key, size_t key_len,
                     const char *label,
                     const uint8_t *data, size_t data_len,
                     uint8_t *out, size_t out_len)
{
    uint8_t buf[80];
    size_t pos = 0;
    uint8_t i = 0;
    size_t label_len = strlen(label);
    while (pos < out_len) {
        unsigned int maclen = 0;
        uint8_t mac[20];
        HMAC_CTX *ctx = HMAC_CTX_new();
        HMAC_Init_ex(ctx, key, (int)key_len, EVP_sha1(), NULL);
        HMAC_Update(ctx, (const uint8_t *)label, label_len + 1); /* include NUL */
        HMAC_Update(ctx, data, data_len);
        HMAC_Update(ctx, &i, 1);
        HMAC_Final(ctx, mac, &maclen);
        HMAC_CTX_free(ctx);
        size_t n = out_len - pos;
        if (n > maclen) n = maclen;
        memcpy(buf + pos, mac, n);
        pos += maclen;
        i++;
    }
    memcpy(out, buf, out_len);
}

/* IEEE 802.11 KDF (SHA256), used by AKM PSK-SHA256. */
static void kdf_sha256(const uint8_t *key, size_t key_len,
                       const char *label,
                       const uint8_t *data, size_t data_len,
                       uint8_t *out, size_t out_len)
{
    uint16_t i = 1;
    uint16_t length_le = (uint16_t)(out_len * 8);
    size_t pos = 0;
    size_t label_len = strlen(label);
    while (pos < out_len) {
        unsigned int maclen = 0;
        uint8_t mac[32];
        uint8_t ile[2] = { (uint8_t)(i & 0xff), (uint8_t)(i >> 8) };
        uint8_t lle[2] = { (uint8_t)(length_le & 0xff), (uint8_t)(length_le >> 8) };
        HMAC_CTX *ctx = HMAC_CTX_new();
        HMAC_Init_ex(ctx, key, (int)key_len, EVP_sha256(), NULL);
        HMAC_Update(ctx, ile, 2);
        HMAC_Update(ctx, (const uint8_t *)label, label_len);
        HMAC_Update(ctx, data, data_len);
        HMAC_Update(ctx, lle, 2);
        HMAC_Final(ctx, mac, &maclen);
        HMAC_CTX_free(ctx);
        size_t n = out_len - pos;
        if (n > maclen) n = maclen;
        memcpy(out + pos, mac, n);
        pos += maclen;
        i++;
    }
}

void wd_derive_ptk(const uint8_t pmk[32], int akm,
                   const uint8_t aa[6], const uint8_t spa[6],
                   const uint8_t anonce[32], const uint8_t snonce[32],
                   uint8_t *ptk, size_t ptk_len)
{
    /* data = min(AA,SPA) || max(AA,SPA) || min(ANonce,SNonce) || max(...) */
    uint8_t data[76];
    const uint8_t *a1 = aa, *a2 = spa;
    if (memcmp(aa, spa, 6) > 0) { a1 = spa; a2 = aa; }
    const uint8_t *n1 = anonce, *n2 = snonce;
    if (memcmp(anonce, snonce, 32) > 0) { n1 = snonce; n2 = anonce; }
    memcpy(data, a1, 6);
    memcpy(data + 6, a2, 6);
    memcpy(data + 12, n1, 32);
    memcpy(data + 44, n2, 32);

    if (akm == WD_AKM_PSK_SHA256)
        kdf_sha256(pmk, 32, "Pairwise key expansion", data, 76, ptk, ptk_len);
    else
        prf_sha1(pmk, 32, "Pairwise key expansion", data, 76, ptk, ptk_len);
}

/* ------------------------------------------------------------------ */
/* EAPOL-Key MIC                                                     */
/* ------------------------------------------------------------------ */
void wd_eapol_mic(int key_desc_ver, const uint8_t kck[16],
                  const uint8_t *eapol, size_t eapol_len, uint8_t out[16])
{
    memset(out, 0, 16);
    if (key_desc_ver == WD_KDV_V1_MD5) {
        unsigned int l = 0;
        HMAC(EVP_md5(), kck, 16, eapol, eapol_len, out, &l);
    } else if (key_desc_ver == WD_KDV_V2_SHA1) {
        uint8_t mac[20];
        unsigned int l = 0;
        HMAC(EVP_sha1(), kck, 16, eapol, eapol_len, mac, &l);
        memcpy(out, mac, 16); /* HMAC-SHA1-128: truncate to 16 */
    } else { /* v3: AES-128-CMAC */
        size_t l = 0;
        CMAC_CTX *ctx = CMAC_CTX_new();
        CMAC_Init(ctx, kck, 16, EVP_aes_128_cbc(), NULL);
        CMAC_Update(ctx, eapol, eapol_len);
        CMAC_Final(ctx, out, &l);
        CMAC_CTX_free(ctx);
    }
}

/* ------------------------------------------------------------------ */
/* AES Key Unwrap (RFC 3394)                                          */
/* ------------------------------------------------------------------ */
int wd_aes_unwrap(const uint8_t *kek, size_t kek_len,
                  const uint8_t *in, size_t in_len, uint8_t *out)
{
    if (in_len < 24 || (in_len % 8) != 0) return -1;
    size_t n = in_len / 8 - 1;             /* number of 64-bit data blocks */
    uint8_t a[8];
    memcpy(a, in, 8);
    memcpy(out, in + 8, n * 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *c = kek_len == 32 ? EVP_aes_256_ecb()
                        : kek_len == 24 ? EVP_aes_192_ecb()
                        : EVP_aes_128_ecb();
    EVP_DecryptInit_ex(ctx, c, NULL, kek, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);

    for (int j = 5; j >= 0; j--) {
        for (size_t i = n; i >= 1; i--) {
            uint8_t blk[16], dec[16];
            uint64_t t = (uint64_t)(n * (unsigned)j + i);
            memcpy(blk, a, 8);
            memcpy(blk + 8, out + (i - 1) * 8, 8);
            /* A ^= t (big-endian) */
            for (int b = 0; b < 8; b++)
                blk[7 - b] ^= (uint8_t)(t >> (8 * b));
            int outl = 0;
            EVP_DecryptUpdate(ctx, dec, &outl, blk, 16);
            memcpy(a, dec, 8);
            memcpy(out + (i - 1) * 8, dec + 8, 8);
        }
    }
    EVP_CIPHER_CTX_free(ctx);

    /* default IV check */
    static const uint8_t iv[8] = {0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
    return memcmp(a, iv, 8) == 0 ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* RC4 Key Data (WPA1 / key-descriptor v1)                            */
/* ------------------------------------------------------------------ */
void wd_rc4_keydata(const uint8_t key_iv[16], const uint8_t kek[16],
                    const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t rc4key[32];
    memcpy(rc4key, key_iv, 16);
    memcpy(rc4key + 16, kek, 16);
    RC4_KEY k;
    RC4_set_key(&k, 32, rc4key);
    uint8_t dump[256];
    RC4(&k, 256, (const unsigned char *)dump, dump); /* discard 256 bytes */
    RC4(&k, len, in, out);
}

/* ------------------------------------------------------------------ */
/* CCMP-128                                                           */
/* ------------------------------------------------------------------ */
/* One AES-CCM context per thread, reused across frames (CCM must be re-keyed
 * per message, but reusing the context avoids a malloc/free on the hot path). */
static __thread EVP_CIPHER_CTX *ccm_ctx;
static void ccm_cleanup(void) { }  /* ctx leaks at thread exit; process is short-lived */

int wd_ccmp_decrypt(const uint8_t tk[16],
                    const uint8_t nonce[13],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t *out)
{
    if (data_len < 8) return -1;
    size_t ct_len = data_len - 8;
    const uint8_t *tag = data + ct_len;

    EVP_CIPHER_CTX *ctx = ccm_ctx;
    if (!ctx) { ctx = ccm_ctx = EVP_CIPHER_CTX_new(); if (!ctx) return -1; (void)ccm_cleanup; }

    int ok = 0, outl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 13, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 8, (void *)tag) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, tk, nonce) == 1) {
        int tmp = 0;
        /* total ciphertext length must be declared before AAD */
        EVP_DecryptUpdate(ctx, NULL, &tmp, NULL, (int)ct_len);
        EVP_DecryptUpdate(ctx, NULL, &tmp, aad, (int)aad_len);
        /* With CCM, a successful tag check makes this call return >0. */
        ok = EVP_DecryptUpdate(ctx, out, &outl, data, (int)ct_len) > 0;
    }
    EVP_CIPHER_CTX_reset(ctx);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* CRC32 (IEEE 802.3)                                                 */
/* ------------------------------------------------------------------ */
static uint32_t crc_table[256];
static int crc_ready = 0;
static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_ready = 1;
}
uint32_t wd_crc32(const uint8_t *data, size_t len)
{
    if (!crc_ready) crc_init();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        c = crc_table[(c ^ data[i]) & 0xff] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* ------------------------------------------------------------------ */
/* TKIP                                                               */
/* ------------------------------------------------------------------ */
#define Rol16(v,n) ((uint16_t)(((v) << (n)) | ((v) >> (16 - (n)))))
#define Ror16(v,n) ((uint16_t)(((v) >> (n)) | ((v) << (16 - (n)))))
#define Lo8(v)  ((uint8_t)((v) & 0xff))
#define Hi8(v)  ((uint8_t)(((v) >> 8) & 0xff))
#define Mk16(hi,lo) ((uint16_t)(((uint16_t)(hi) << 8) | (uint8_t)(lo)))

/* TKIP S-box */
static const uint16_t tkip_sbox[256] = {
0xC6A5,0xF884,0xEE99,0xF68D,0xFF0D,0xD6BD,0xDEB1,0x9154,
0x6050,0x0203,0xCEA9,0x567D,0xE719,0xB562,0x4DE6,0xEC9A,
0x8F45,0x1F9D,0x8940,0xFA87,0xEF15,0xB2EB,0x8EC9,0xFB0B,
0x41EC,0xB367,0x5FFD,0x45EA,0x23BF,0x53F7,0xE496,0x9B5B,
0x75C2,0xE11C,0x3DAE,0x4C6A,0x6C5A,0x7E41,0xF502,0x834F,
0x685C,0x51F4,0xD134,0xF908,0xE293,0xAB73,0x6253,0x2A3F,
0x080C,0x9552,0x4665,0x9D5E,0x3028,0x37A1,0x0A0F,0x2FB5,
0x0E09,0x2436,0x1B9B,0xDF3D,0xCD26,0x4E69,0x7FCD,0xEA9F,
0x121B,0x1D9E,0x5874,0x342E,0x362D,0xDCB2,0xB4EE,0x5BFB,
0xA4F6,0x764D,0xB761,0x7DCE,0x527B,0xDD3E,0x5E71,0x1397,
0xA6F5,0xB968,0x0000,0xC12C,0x4060,0xE31F,0x79C8,0xB6ED,
0xD4BE,0x8D46,0x67D9,0x724B,0x94DE,0x98D4,0xB0E8,0x854A,
0xBB6B,0xC52A,0x4FE5,0xED16,0x86C5,0x9AD7,0x6655,0x1194,
0x8ACF,0xE910,0x0406,0xFE81,0xA0F0,0x7844,0x25BA,0x4BE3,
0xA2F3,0x5DFE,0x80C0,0x058A,0x3FAD,0x21BC,0x7048,0xF104,
0x63DF,0x77C1,0xAF75,0x4263,0x2030,0xE51A,0xFD0E,0xBF6D,
0x814C,0x1814,0x2635,0xC32F,0xBEE1,0x35A2,0x88CC,0x2E39,
0x9357,0x55F2,0xFC82,0x7A47,0xC8AC,0xBAE7,0x322B,0xE695,
0xC0A0,0x1998,0x9ED1,0xA37F,0x4466,0x547E,0x3BAB,0x0B83,
0x8CCA,0xC729,0x6BD3,0x283C,0xA779,0xBCE2,0x161D,0xAD76,
0xDB3B,0x6456,0x744E,0x141E,0x92DB,0x0C0A,0x486C,0xB8E4,
0x9F5D,0xBD6E,0x43EF,0xC4A6,0x39A8,0x31A4,0xD337,0xF28B,
0xD532,0x8B43,0x6E59,0xDAB7,0x018C,0xB164,0x9CD2,0x49E0,
0xD8B4,0xACFA,0xF307,0xCF25,0xCAAF,0xF48E,0x47E9,0x1018,
0x6FD5,0xF088,0x4A6F,0x5C72,0x3824,0x57F1,0x73C7,0x9751,
0xCB23,0xA17C,0xE89C,0x3E21,0x96DD,0x61DC,0x0D86,0x0F85,
0xE090,0x7C42,0x71C4,0xCCAA,0x90D8,0x0605,0xF701,0x1C12,
0xC2A3,0x6A5F,0xAEF9,0x69D0,0x1791,0x9958,0x3A27,0x27B9,
0xD938,0xEB13,0x2BB3,0x2233,0xD2BB,0xA970,0x0789,0x33A7,
0x2DB6,0x3C22,0x1592,0xC920,0x8749,0xAAFF,0x5078,0xA57A,
0x038F,0x59F8,0x0980,0x1A17,0x65DA,0xD731,0x84C6,0xD0B8,
0x82C3,0x29B0,0x5A77,0x1E11,0x7BCB,0xA8FC,0x6DD6,0x2C3A,
};
static inline uint16_t tkip_s(uint16_t v)
{
    return tkip_sbox[Lo8(v)] ^ Rol16(tkip_sbox[Hi8(v)], 8);
}

/* Phase 1: TA + TK + TSC(hi32) -> TTAK (5 x 16-bit) */
static void tkip_phase1(uint16_t ttak[5], const uint8_t tk[16],
                        const uint8_t ta[6], uint32_t iv32)
{
    ttak[0] = Lo8(iv32) | (Hi8(iv32) << 8);
    ttak[1] = (uint16_t)((iv32 >> 16) & 0xffff);
    ttak[2] = Mk16(ta[1], ta[0]);
    ttak[3] = Mk16(ta[3], ta[2]);
    ttak[4] = Mk16(ta[5], ta[4]);
    for (int i = 0; i < 8; i++) {
        int j = 2 * (i & 1);
        ttak[0] += tkip_s(ttak[4] ^ Mk16(tk[1 + j], tk[0 + j]));
        ttak[1] += tkip_s(ttak[0] ^ Mk16(tk[5 + j], tk[4 + j]));
        ttak[2] += tkip_s(ttak[1] ^ Mk16(tk[9 + j], tk[8 + j]));
        ttak[3] += tkip_s(ttak[2] ^ Mk16(tk[13 + j], tk[12 + j]));
        ttak[4] += tkip_s(ttak[3] ^ Mk16(tk[1 + j], tk[0 + j])) + i;
    }
}

/* Phase 2: TTAK + TK + TSC(lo16) -> 16-byte RC4 seed (WEP seed). */
static void tkip_phase2(uint8_t rc4key[16], const uint8_t tk[16],
                        const uint16_t ttak[5], uint16_t iv16)
{
    uint16_t ppk[6];
    ppk[0] = ttak[0];
    ppk[1] = ttak[1];
    ppk[2] = ttak[2];
    ppk[3] = ttak[3];
    ppk[4] = ttak[4];
    ppk[5] = ttak[4] + iv16;

    ppk[0] += tkip_s(ppk[5] ^ Mk16(tk[1], tk[0]));
    ppk[1] += tkip_s(ppk[0] ^ Mk16(tk[3], tk[2]));
    ppk[2] += tkip_s(ppk[1] ^ Mk16(tk[5], tk[4]));
    ppk[3] += tkip_s(ppk[2] ^ Mk16(tk[7], tk[6]));
    ppk[4] += tkip_s(ppk[3] ^ Mk16(tk[9], tk[8]));
    ppk[5] += tkip_s(ppk[4] ^ Mk16(tk[11], tk[10]));
    ppk[0] += Rol16(ppk[5] ^ Mk16(tk[13], tk[12]), 1);
    ppk[1] += Rol16(ppk[0] ^ Mk16(tk[15], tk[14]), 1);
    ppk[2] += Rol16(ppk[1], 1);
    ppk[3] += Rol16(ppk[2], 1);
    ppk[4] += Rol16(ppk[3], 1);
    ppk[5] += Rol16(ppk[4], 1);

    rc4key[0] = Hi8(iv16);
    rc4key[1] = (Hi8(iv16) | 0x20) & 0x7f;
    rc4key[2] = Lo8(iv16);
    rc4key[3] = Lo8((ppk[5] ^ Mk16(tk[1], tk[0])) >> 1);
    for (int i = 0; i < 6; i++) {
        rc4key[4 + 2 * i] = Lo8(ppk[i]);
        rc4key[5 + 2 * i] = Hi8(ppk[i]);
    }
}

int wd_tkip_decrypt(const uint8_t tk[16], const uint8_t ta[6],
                    const uint8_t tsc[6],
                    const uint8_t *in, size_t len, uint8_t *out)
{
    if (len < 4) return -1;
    uint32_t iv32 = (uint32_t)tsc[2] | ((uint32_t)tsc[3] << 8) |
                    ((uint32_t)tsc[4] << 16) | ((uint32_t)tsc[5] << 24);
    uint16_t iv16 = (uint16_t)tsc[0] | ((uint16_t)tsc[1] << 8);

    uint16_t ttak[5];
    uint8_t rc4key[16];
    tkip_phase1(ttak, tk, ta, iv32);
    tkip_phase2(rc4key, tk, ttak, iv16);

    RC4_KEY k;
    RC4_set_key(&k, 16, rc4key);
    RC4(&k, len, in, out);

    size_t plen = len - 4;
    uint32_t icv = (uint32_t)out[plen] | ((uint32_t)out[plen + 1] << 8) |
                   ((uint32_t)out[plen + 2] << 16) | ((uint32_t)out[plen + 3] << 24);
    return wd_crc32(out, plen) == icv ? 0 : -1;
}
