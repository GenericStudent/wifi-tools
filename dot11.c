/* dot11.c - see dot11.h */
#include "dot11.h"
#include "crypto.h"
#include <string.h>

/* ------------------------------------------------------------------ */
/* 802.11 MAC header                                                  */
/* ------------------------------------------------------------------ */
int dot11_parse(const uint8_t *f, uint32_t len, dot11_t *h)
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

void dot11_bssid_sta(const dot11_t *h, uint8_t bssid[6], uint8_t sta[6])
{
    if (h->tods && !h->fromds) { memcpy(bssid, h->a1, 6); memcpy(sta, h->a2, 6); }
    else if (h->fromds && !h->tods) { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); }
    else if (!h->tods && !h->fromds) { memcpy(bssid, h->a3, 6); memcpy(sta, h->a2, 6); }
    else { memcpy(bssid, h->a2, 6); memcpy(sta, h->a1, 6); }
}

int dot11_payload_is_ip(const uint8_t *p, uint32_t len)
{
    if (len < 8) return 0;
    if (!(p[0]==0xaa && p[1]==0xaa && p[2]==0x03 && p[3]==0 && p[4]==0 && p[5]==0)) return 0;
    uint16_t et = (uint16_t)((p[6] << 8) | p[7]);
    return et == 0x0800 || et == 0x86dd;
}

/* ------------------------------------------------------------------ */
/* radiotap / PPI / Prism stripping                                   */
/* ------------------------------------------------------------------ */
/* Walk a PPI header's fields for the 802.11-Common record (pfh_type 2),
 * returning its FCS-present flag in *fcs and channel frequency (MHz) in *freq.
 * Either output may be NULL. Safe on truncated / malformed headers. */
static void ppi_common(const uint8_t *pkt, uint32_t caplen, int *fcs, int *freq)
{
    if (fcs) *fcs = 0;
    if (freq) *freq = 0;
    if (caplen < 8) return;
    uint16_t hlen = rd16le(pkt + 2);
    if (hlen > caplen || hlen < 8) return;
    size_t o = 8;
    while (o + 4 <= hlen) {
        uint16_t ftype = rd16le(pkt + o);
        uint16_t flen  = rd16le(pkt + o + 2);
        size_t fdata = o + 4;
        if (fdata + flen > hlen) break;
        if (ftype == 2 && flen >= 20) {              /* 802.11-Common */
            uint16_t cflags = rd16le(pkt + fdata + 8);
            if (fcs)  *fcs  = (cflags & 0x1) ? 1 : 0;  /* bit0: FCS at frame end */
            if (freq) *freq = rd16le(pkt + fdata + 12);
        }
        o = fdata + flen;
    }
}

int dot11_l2_offset(int linktype, const uint8_t *pkt, uint32_t caplen,
                    int *fcs, int *flags_off)
{
    *fcs = 0; *flags_off = -1;
    if (linktype == DLT_IEEE802_11) return 0;
    if (linktype == DLT_RADIOTAP) {
        if (caplen < 8) return -1;
        uint16_t rtlen = rd16le(pkt + 2);
        if (rtlen > caplen) return -1;
        size_t pres_off = 4; uint32_t present; int words = 0;
        do { present = rd32le(pkt + pres_off); pres_off += 4; words++; }
        while ((present & 0x80000000u) && pres_off + 4 <= rtlen && words < 16);
        uint32_t p0 = rd32le(pkt + 4);
        size_t foff = pres_off;
        if (p0 & (1u << 0)) { foff = (foff + 7) & ~(size_t)7; foff += 8; } /* TSFT */
        if (p0 & (1u << 1)) {                                             /* Flags */
            if (foff < rtlen) { *flags_off = (int)foff; if (pkt[foff] & 0x10) *fcs = 1; }
        }
        return (int)rtlen;
    }
    if (linktype == DLT_PPI) {
        if (caplen < 8) return -1;
        uint16_t len = rd16le(pkt + 2);
        if (len > caplen) return -1;
        ppi_common(pkt, caplen, fcs, NULL);          /* honour FCS-present flag */
        return len;
    }
    if (linktype == DLT_PRISM) {
        if (caplen < 4) return -1;
        uint32_t msglen = rd32le(pkt + 4);
        if (msglen >= caplen || msglen < 8) return 144;
        return (int)msglen;
    }
    return -1;
}

/* Clear the "FCS present" indication in a copied link-layer header, for use
 * when the trailing FCS has been stripped from the frame (e.g. after decrypt).
 * Covers radiotap (Flags bit 0x10) and PPI (802.11-Common Flags bit 0x0001);
 * other link types carry no such flag. `pkt` is written in place. */
void dot11_clear_fcs_flag(int linktype, uint8_t *pkt, uint32_t caplen)
{
    if (linktype == DLT_RADIOTAP) {
        int fcs, fo;
        dot11_l2_offset(linktype, pkt, caplen, &fcs, &fo);
        if (fo >= 0 && (uint32_t)fo < caplen) pkt[fo] &= ~0x10;
    } else if (linktype == DLT_PPI) {
        if (caplen < 8) return;
        uint16_t hlen = rd16le(pkt + 2);
        if (hlen > caplen || hlen < 8) return;
        size_t o = 8;
        while (o + 4 <= hlen) {
            uint16_t ftype = rd16le(pkt + o), flen = rd16le(pkt + o + 2);
            size_t fdata = o + 4;
            if (fdata + flen > hlen) break;
            if (ftype == 2 && flen >= 20) pkt[fdata + 8] &= ~0x01;   /* FCS-present bit */
            o = fdata + flen;
        }
    }
}

int dot11_radiotap_freq(int linktype, const uint8_t *pkt, uint32_t caplen)
{
    if (linktype == DLT_PPI) { int f = 0; ppi_common(pkt, caplen, NULL, &f); return f; }
    if (linktype != DLT_RADIOTAP || caplen < 8) return 0;
    uint16_t rtlen = rd16le(pkt + 2);
    if (rtlen > caplen) return 0;

    /* Skip any chained present bitmaps to find where the data fields start. */
    size_t pres_off = 4; uint32_t present; int words = 0;
    do { present = rd32le(pkt + pres_off); pres_off += 4; words++; }
    while ((present & 0x80000000u) && pres_off + 4 <= rtlen && words < 16);
    uint32_t p0 = rd32le(pkt + 4);

    /* Alignment and size of radiotap data fields, bits 0..18. Field 3 is
     * Channel (u16 freq + u16 flags); field 18 is XChannel (u32 flags +
     * u16 freq + u8 channel + u8 maxpower). */
    static const uint8_t al[] = {8,1,1,2,2,1,1,2,2,2,1,1,1,1,2,2,1,1,4};
    static const uint8_t sz[] = {8,1,1,4,2,1,1,2,2,2,1,1,1,1,2,2,1,1,8};
    size_t foff = pres_off;
    for (int b = 0; b < 19; b++) {
        if (!(p0 & (1u << b))) continue;
        foff = (foff + al[b] - 1) & ~(size_t)(al[b] - 1);
        if (foff + sz[b] > rtlen) return 0;
        if (b == 3)  return rd16le(pkt + foff);        /* Channel freq (MHz) */
        if (b == 18) return rd16le(pkt + foff + 4);    /* XChannel freq (MHz) */
        foff += sz[b];
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* RSN / WPA IE                                                       */
/* ------------------------------------------------------------------ */
void dot11_parse_rsn(rsn_info_t *out, const uint8_t *ie, int len, int is_wpa1)
{
    int o = 0;
    if (len < 2) return;
    o += 2;                                              /* version */
    if (o + 4 > len) return;
    out->group = ie[o + 3]; o += 4;
    if (o + 2 > len) return;
    int pwc = rd16le(ie + o); o += 2;
    if (pwc >= 1 && o + 4 <= len) out->pairwise = ie[o + 3];
    o += 4 * pwc;
    if (o + 2 > len) return;
    int akmc = rd16le(ie + o); o += 2;
    for (int i = 0; i < akmc && o + 4 <= len; i++, o += 4) {
        uint8_t t = ie[o + 3];
        if (t == 8 || t == 9) out->sae = 1;
        else out->akm = t;
    }
    if (is_wpa1 && out->pairwise == 0) out->pairwise = WD_CIPHER_TKIP;
}

/* ------------------------------------------------------------------ */
/* EAPOL                                                              */
/* ------------------------------------------------------------------ */
const uint8_t *dot11_find_eapol(const uint8_t *f, int hdrlen, uint32_t flen, uint32_t *elen)
{
    uint32_t o = hdrlen;
    if (o + 8 > flen) return NULL;
    if (!(f[o]==0xaa && f[o+1]==0xaa && f[o+2]==0x03 &&
          f[o+3]==0 && f[o+4]==0 && f[o+5]==0)) return NULL;
    if (rd16be(f + o + 6) != 0x888e) return NULL;
    *elen = flen - (o + 8);
    return f + o + 8;
}

int dot11_parse_eapol(const uint8_t *f, int hdrlen, uint32_t flen, eapol_key_t *out)
{
    memset(out, 0, sizeof(*out));
    uint32_t elen;
    const uint8_t *e = dot11_find_eapol(f, hdrlen, flen, &elen);
    if (!e || elen < 95) return -1;
    if (e[1] != 3) return -1;                            /* EAPOL-Key */
    uint32_t body = rd16be(e + 2);
    if (4 + body > elen) body = elen - 4;
    const uint8_t *k = e + 4;
    uint16_t kinfo = rd16be(k + 1);
    out->valid = 1;
    out->ver = kinfo & 0x07;
    out->pairwise = (kinfo >> 3) & 1;
    out->install  = (kinfo >> 6) & 1;
    out->ack      = (kinfo >> 7) & 1;
    out->mic      = (kinfo >> 8) & 1;
    out->secure   = (kinfo >> 9) & 1;
    out->encrypted= (kinfo >> 12) & 1;
    out->nonce = k + 13;
    out->key_iv = k + 45;
    out->mic_field = k + 77;
    uint16_t dlen = rd16be(k + 93);
    if (95u + dlen > body) dlen = (body > 95) ? body - 95 : 0;
    out->keydata = k + 95;
    out->keydata_len = dlen;
    out->eapol = e;
    out->eapol_len = 4 + body;
    out->mic_offset = (size_t)(out->mic_field - e);
    return 0;
}

int dot11_extract_gtk(const uint8_t *kd, size_t len, uint8_t *idx,
                      uint8_t *gtk, uint8_t *gtk_len)
{
    size_t o = 0;
    while (o + 2 <= len) {
        uint8_t id = kd[o], l = kd[o + 1];
        if (o + 2 + l > len) break;
        if (id == 0xdd && l >= 6 && kd[o+2]==0x00 && kd[o+3]==0x0f &&
            kd[o+4]==0xac && kd[o+5]==0x01) {            /* GTK KDE */
            *idx = kd[o + 6] & 0x03;
            uint8_t klen = (uint8_t)(l - 4 - 2);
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

/* ------------------------------------------------------------------ */
/* frame-level ciphers                                                */
/* ------------------------------------------------------------------ */
int dot11_ccmp_decrypt(const uint8_t tk[16], const dot11_t *h,
                       const uint8_t *mpdu, uint32_t mlen, uint8_t *out)
{
    const uint8_t *ch = mpdu + h->hdrlen;
    const uint8_t *data = ch + 8;
    if ((uint32_t)h->hdrlen + 8 >= mlen) return -1;
    uint32_t dlen = mlen - h->hdrlen - 8;
    uint8_t pn[6] = { ch[0], ch[1], ch[4], ch[5], ch[6], ch[7] };

    uint8_t nonce[13];
    nonce[0] = (uint8_t)h->tid;
    memcpy(nonce + 1, h->a2, 6);
    nonce[7]=pn[5]; nonce[8]=pn[4]; nonce[9]=pn[3]; nonce[10]=pn[2]; nonce[11]=pn[1]; nonce[12]=pn[0];

    uint8_t aad[32]; int al = 0;
    aad[0] = mpdu[0] & 0x8f; aad[1] = mpdu[1] & 0xc7; al = 2;
    memcpy(aad + al, h->a1, 6); al += 6;
    memcpy(aad + al, h->a2, 6); al += 6;
    memcpy(aad + al, h->a3, 6); al += 6;
    aad[al++] = mpdu[22] & 0x0f; aad[al++] = 0;
    if (h->a4) { memcpy(aad + al, h->a4, 6); al += 6; }
    if (h->qos) { aad[al++] = (uint8_t)h->tid; aad[al++] = 0; }

    return wd_ccmp_decrypt(tk, nonce, aad, al, data, dlen, out) == 0 ? (int)(dlen - 8) : -1;
}

int dot11_tkip_decrypt(const uint8_t tk[16], const dot11_t *h,
                       const uint8_t *mpdu, uint32_t mlen, uint8_t *out)
{
    const uint8_t *ch = mpdu + h->hdrlen;
    if ((uint32_t)h->hdrlen + 8 >= mlen) return -1;
    uint32_t dlen = mlen - h->hdrlen - 8;
    uint8_t tsc[6] = { ch[2], ch[0], ch[4], ch[5], ch[6], ch[7] };
    if (wd_tkip_decrypt(tk, h->a2, tsc, ch + 8, dlen, out) != 0) return -1;
    int plen = (int)dlen - 4 - 8;                        /* ICV + Michael MIC */
    return plen >= 0 ? plen : -1;
}
