/* ============================================================================
 * ESP32-C3 sensor-mesh firmware for `wifi-collector --coordinator`.
 *
 * Every board sniffs 802.11 in promiscuous mode and reconstructs WPA/WPA2
 * 4-way handshakes (plus beacon SSIDs). One board is the COORDINATOR (plugged into
 * the laptop over USB); the rest are SENSORS daisy-chained to it over I2C
 * (5V + GND + SDA + SCL). The coordinator polls the sensors, merges their
 * handshakes with its own, and streams everything to the laptop as the text
 * line protocol in ../PROTOCOL.md. The coordinator also divides the 2.4 GHz
 * channels among the online boards so the mesh covers the band in parallel.
 *
 * Roles: auto-detected at boot (USB CDC connected => coordinator) unless
 * FORCE_ROLE_COORDINATOR / FORCE_ROLE_SENSOR is defined (see platformio.ini).
 *
 * This file is self-contained; the 802.11 / EAPOL parsing is a compact port of
 * the host tool's dot11 parser, kept minimal for the sniffer hot path.
 * ========================================================================== */
#include <Arduino.h>
#include <Wire.h>
#include <WiFi.h>
#include "esp_wifi.h"
#include "esp_mac.h"
#include "esp_log.h"

/* Give the Arduino loop task some extra stack as margin: coordinator_tick()
 * walks the I2C driver (a deep call chain) and also prints. Not strictly
 * required (large per-record buffers are kept off the stack as statics), but
 * cheap insurance. */
SET_LOOP_TASK_STACK_SIZE(16 * 1024);

#ifndef I2C_SDA
#define I2C_SDA 3
#endif
#ifndef I2C_SCL
#define I2C_SCL 4
#endif

/* Onboard LED. The ESP32-C3 Super Mini's blue LED is on GPIO8 and is active-low
 * (drive LOW = lit). GPIO8 is a boot strapping pin: it must be high at reset,
 * which the board's pull-up (LED off) already ensures, so using it as the LED is
 * safe. Override with -DLED_PIN=<n> and/or -DLED_ACTIVE_HIGH if your board differs. */
#ifndef LED_PIN
#define LED_PIN 8
#endif
#ifdef LED_ACTIVE_HIGH
#define LED_ON  HIGH
#define LED_OFF LOW
#else
#define LED_ON  LOW
#define LED_OFF HIGH
#endif
#define EAPOL_BLINK_MS 10000   /* fast-blink this long after seeing EAPOL */
#define EAPOL_BLINK_PERIOD 80  /* fast-blink half-period (ms) */
#define LINK_BLINK_MS 70       /* brief flash on each mesh (I2C) exchange */

#define CH_MIN 1
#define CH_MAX 13
#define HOP_MS 300          /* dwell per channel when a board hops a slice */
#define HS_RING 8           /* completed handshakes buffered per board */
#define PART_MAX 16         /* partial-handshake table (BSSID,STA) slots */
#define SSID_MAX 24         /* BSSID->SSID cache slots */
#define EAPOL_MAX 256

/* ---- I2C protocol (see PROTOCOL.md) ----
 * One command: POLL. The coordinator writes [CMD_POLL, idx, total] with a STOP
 * (so the slave's onReceive runs and prepares the reply), yields briefly, then
 * reads a single fixed-size Report. This fits the arduino-esp32 3.x slave event
 * model, which only dispatches the receive callback on a STOP — a repeated-start
 * read would fire onRequest before onReceive and return stale data. A magic byte
 * and trailing checksum let the coordinator reject any mis-timed/garbled read. */
enum { CMD_POLL = 0x01 };
#define MESH_MAGIC 0xA7

/* A completed handshake, as shipped to the laptop / over I2C. Packed so the
 * sensor and coordinator agree on the wire layout byte-for-byte. */
struct __attribute__((packed)) HsRec {
    uint8_t  bssid[6], sta[6];
    uint8_t  ssid[32];
    uint8_t  ssid_len;
    uint8_t  ver;
    uint8_t  ch;
    uint8_t  anonce[32], snonce[32], mic[16];
    uint16_t eapol_len;
    uint8_t  eapol[EAPOL_MAX];
};
#define HSREC_SIZE (int)sizeof(HsRec)

/* The fixed reply to a POLL: node status plus (optionally) one handshake.
 * magic first, 8-bit checksum (sum of all preceding bytes) last. */
struct __attribute__((packed)) Report {
    uint8_t  magic;         /* MESH_MAGIC */
    uint8_t  mac[6];
    uint8_t  state;         /* 0 boot, 1 sniff, 2 lock, 3 coordinator */
    uint8_t  ch;
    uint8_t  hs_pending;
    uint32_t up;            /* seconds */
    uint8_t  has_hs;        /* 1 => hs below is valid */
    HsRec    hs;
    uint8_t  sum;
};
#define REPORT_SIZE (int)sizeof(Report)

/* ---------------------------------------------------------------- globals */
enum Role { ROLE_COORDINATOR, ROLE_SENSOR };
static Role role;
static uint8_t self_mac[6];
static volatile uint8_t assign_idx = 0, assign_total = 1;   /* channel slice */
static volatile uint8_t cur_ch = CH_MIN;
static volatile uint8_t cur_state = 0;

/* Smart dwell: a channel's dwell grows with how busy it is. Busyness blends a
 * locally-measured frame rate (every node counts frames it sniffs per channel)
 * with a global hint the collector pushes down (coordinator -> sensors). Both
 * are per-channel, indexed 1..CH_MAX. */
static volatile uint16_t ch_frames[CH_MAX + 2];   /* frames seen on a channel since last hop (sniffer cb) */
static float             ch_act[CH_MAX + 2];       /* EMA of frames/dwell (hop code) */
static volatile uint8_t  ch_weight[CH_MAX + 2];    /* collector-supplied busyness, 0..255 */
#define DWELL_MAX_MULT 5                            /* dwell never exceeds base * this */

/* LED signalling. Set from the sniffer callback / I2C ISR (just storing a
 * deadline — cheap and ISR-safe); the actual pin is driven by led_tick() in the
 * main loop so nothing blocks in an interrupt context. */
static volatile uint32_t led_eapol_until = 0;   /* fast-blink while now < this */
static volatile uint32_t led_link_until  = 0;   /* brief flash while now < this */
static inline void led_eapol_seen()    { led_eapol_until = millis() + EAPOL_BLINK_MS; }
static inline void led_link_activity() { led_link_until  = millis() + LINK_BLINK_MS; }
static void led_tick()
{
    uint32_t now = millis();
    int on;
    if ((int32_t)(led_eapol_until - now) > 0)      on = (int)((now / EAPOL_BLINK_PERIOD) & 1); /* fast blink */
    else if ((int32_t)(led_link_until - now) > 0)  on = 1;                                     /* link flash */
    else                                           on = 0;                                     /* idle: off */
    digitalWrite(LED_PIN, on ? LED_ON : LED_OFF);
}

/* completed-handshake ring (producer = sniffer cb, consumer = main/I2C) */
static portMUX_TYPE ring_mux = portMUX_INITIALIZER_UNLOCKED;
static HsRec  hs_ring[HS_RING];
static volatile int hs_head = 0, hs_tail = 0, hs_count = 0;

/* partial handshakes awaiting their other half */
struct Part { uint8_t bssid[6], sta[6]; uint8_t anonce[32], snonce[32], mic[16];
              uint16_t eapol_len; uint8_t eapol[EAPOL_MAX]; uint8_t ver;
              bool have_a, have_m2; uint32_t ts; };
static Part parts[PART_MAX];

/* BSSID -> SSID cache from beacons/probe responses */
struct SsidEnt { uint8_t bssid[6]; uint8_t ssid[32]; uint8_t len; uint8_t ch; bool used; bool announced; };
static SsidEnt ssids[SSID_MAX];

/* ---------------------------------------------------------------- helpers */
static uint8_t crc8(const uint8_t *d, int n)
{
    uint8_t c = 0;
    for (int i = 0; i < n; i++) { c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1); }
    return c;
}
static uint8_t sensor_addr_for(const uint8_t mac[6]) { return (uint8_t)(0x10 + (crc8(mac, 6) % 0x40)); }

/* channel slice: does this board cover channel c given (idx,total)? */
static bool covers(int c, int idx, int total)
{
    if (total < 1) total = 1;
    return ((c - CH_MIN) % total) == idx;
}
static int slice_first(int idx, int total)
{
    for (int c = CH_MIN; c <= CH_MAX; c++) if (covers(c, idx, total)) return c;
    return CH_MIN;
}

/* push a completed handshake into the ring (drops oldest if full) */
static void ring_push(const HsRec *r)
{
    portENTER_CRITICAL(&ring_mux);
    hs_ring[hs_head] = *r;
    hs_head = (hs_head + 1) % HS_RING;
    if (hs_count < HS_RING) hs_count++;
    else hs_tail = (hs_tail + 1) % HS_RING;   /* overwrote oldest */
    portEXIT_CRITICAL(&ring_mux);
}
static bool ring_pop(HsRec *out)
{
    bool ok = false;
    portENTER_CRITICAL(&ring_mux);
    if (hs_count > 0) { *out = hs_ring[hs_tail]; hs_tail = (hs_tail + 1) % HS_RING; hs_count--; ok = true; }
    portEXIT_CRITICAL(&ring_mux);
    return ok;
}

/* ---- SSID cache ---- */
static void ssid_remember(const uint8_t bssid[6], const uint8_t *ssid, int len, int ch)
{
    if (len <= 0 || len > 32) return;
    for (int i = 0; i < SSID_MAX; i++)
        if (ssids[i].used && !memcmp(ssids[i].bssid, bssid, 6)) {
            if (ch) ssids[i].ch = (uint8_t)ch; return; }
    for (int i = 0; i < SSID_MAX; i++)
        if (!ssids[i].used) { ssids[i].used = true; ssids[i].announced = false;
            memcpy(ssids[i].bssid, bssid, 6); memcpy(ssids[i].ssid, ssid, len);
            ssids[i].len = (uint8_t)len; ssids[i].ch = (uint8_t)ch; return; }
}
static int ssid_lookup(const uint8_t bssid[6], uint8_t *out)
{
    for (int i = 0; i < SSID_MAX; i++)
        if (ssids[i].used && !memcmp(ssids[i].bssid, bssid, 6)) { memcpy(out, ssids[i].ssid, ssids[i].len); return ssids[i].len; }
    return 0;
}

/* ---- partial-handshake table ---- */
static Part *part_get(const uint8_t bssid[6], const uint8_t sta[6])
{
    for (int i = 0; i < PART_MAX; i++)
        if (parts[i].ts && !memcmp(parts[i].bssid, bssid, 6) && !memcmp(parts[i].sta, sta, 6)) return &parts[i];
    /* allocate (reuse the oldest slot) */
    int oldest = 0; uint32_t best = 0xffffffff;
    for (int i = 0; i < PART_MAX; i++) { if (!parts[i].ts) { oldest = i; break; } if (parts[i].ts < best) { best = parts[i].ts; oldest = i; } }
    memset(&parts[oldest], 0, sizeof(Part));
    memcpy(parts[oldest].bssid, bssid, 6); memcpy(parts[oldest].sta, sta, 6);
    parts[oldest].ts = millis();
    return &parts[oldest];
}

/* ============================================================================
 * 802.11 / EAPOL parsing (promiscuous RX callback, kept lightweight)
 * ========================================================================== */
static inline uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

static void handle_eapol(const uint8_t *bssid, const uint8_t *sta, int ch,
                         const uint8_t *eap, int eaplen)
{
    /* EAPOL header: ver(1) type(1) len(2 be). type 3 = EAPOL-Key. */
    if (eaplen < 95 + 4 || eap[1] != 3) return;
    led_eapol_seen();                           /* saw an EAPOL-Key frame -> fast-blink 10s */
    const uint8_t *k = eap + 4;                 /* key descriptor */
    uint16_t ki = be16(k + 1);                  /* key info */
    int ver   = ki & 0x0007;
    bool pair = ki & 0x0008;
    bool inst = ki & 0x0040;
    bool ack  = ki & 0x0080;
    bool mic  = ki & 0x0100;
    if (!pair) return;
    const uint8_t *nonce = k + 13;              /* 32 bytes */
    uint16_t kdlen = be16(k + 93);
    int frame_len = 4 + 95 + kdlen;             /* whole EAPOL-Key packet */
    if (frame_len > eaplen) frame_len = eaplen;

    Part *p = part_get(bssid, sta);
    p->ver = (uint8_t)ver; p->ts = millis();
    if (ack && !mic) {                          /* M1: ANonce */
        memcpy(p->anonce, nonce, 32); p->have_a = true;
    } else if (!ack && mic && !inst) {          /* M2: SNonce + MIC + frame */
        memcpy(p->snonce, nonce, 32);
        memcpy(p->mic, k + 77, 16);             /* MIC field offset within key desc */
        int n = frame_len; if (n > EAPOL_MAX) n = EAPOL_MAX;
        memcpy(p->eapol, eap, n); p->eapol_len = (uint16_t)n;
        if (81 + 16 <= n) memset(p->eapol + 81, 0, 16);   /* zero MIC for recompute */
        p->have_m2 = true;
    }
    if (p->have_a && p->have_m2) {              /* complete -> emit */
        HsRec r; memset(&r, 0, sizeof(r));
        memcpy(r.bssid, bssid, 6); memcpy(r.sta, sta, 6);
        memcpy(r.anonce, p->anonce, 32); memcpy(r.snonce, p->snonce, 32); memcpy(r.mic, p->mic, 16);
        memcpy(r.eapol, p->eapol, p->eapol_len); r.eapol_len = p->eapol_len;
        r.ver = p->ver; r.ch = (uint8_t)ch;
        r.ssid_len = (uint8_t)ssid_lookup(bssid, r.ssid);
        ring_push(&r);
        p->ts = 0;                              /* free the slot */
    }
}

static void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const uint8_t *f = pkt->payload;
    int len = pkt->rx_ctrl.sig_len;
    int ch  = pkt->rx_ctrl.channel;
    if (ch >= CH_MIN && ch <= CH_MAX) ch_frames[ch]++;   /* busyness sample */
    if (len < 24) return;
    uint8_t fc0 = f[0], fc1 = f[1];
    int ftype = (fc0 >> 2) & 3, fsub = (fc0 >> 4) & 0xf;

    if (type == WIFI_PKT_MGMT && ftype == 0 && (fsub == 8 || fsub == 5)) {
        /* beacon(8)/probe-resp(5): header 24 + fixed 12, then tagged params */
        const uint8_t *bssid = f + 16;          /* addr3 */
        int o = 24 + 12;
        while (o + 2 <= len) {
            int tag = f[o], tlen = f[o + 1];
            if (o + 2 + tlen > len) break;
            if (tag == 0 && tlen <= 32) { ssid_remember(bssid, f + o + 2, tlen, ch); break; }
            o += 2 + tlen;
        }
        return;
    }
    if (type != WIFI_PKT_DATA || ftype != 2) return;

    bool toDS = fc1 & 0x01, fromDS = fc1 & 0x02;
    int hdr = 24;
    if (toDS && fromDS) hdr = 30;               /* 4-address (WDS) */
    if (fsub & 0x08) hdr += 2;                  /* QoS data: +QoS ctrl */
    if (hdr + 8 > len) return;

    const uint8_t *a1 = f + 4, *a2 = f + 10, *a3 = f + 16;
    uint8_t bssid[6], sta[6];
    if (fromDS && !toDS)      { memcpy(bssid, a2, 6); memcpy(sta, a1, 6); }
    else if (toDS && !fromDS) { memcpy(bssid, a1, 6); memcpy(sta, a2, 6); }
    else                      { memcpy(bssid, a3, 6); memcpy(sta, a2, 6); }

    /* LLC/SNAP for EAPOL: AA AA 03 00 00 00 88 8E */
    const uint8_t *l = f + hdr;
    if (l[0] == 0xAA && l[1] == 0xAA && l[2] == 0x03 && l[6] == 0x88 && l[7] == 0x8E)
        handle_eapol(bssid, sta, ch, l + 8, len - (hdr + 8));
}

/* ============================================================================
 * Wi-Fi bring-up + channel hopping
 * ========================================================================== */
static void wifi_sniff_start()
{
    WiFi.mode(WIFI_MODE_STA);
    WiFi.disconnect();
    esp_wifi_set_promiscuous(false);
    wifi_promiscuous_filter_t filt;
    filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(cur_ch, WIFI_SECOND_CHAN_NONE);
    esp_read_mac(self_mac, ESP_MAC_WIFI_STA);
}

/* smart-dwell time (ms) for a channel: base, scaled up by local activity and the
 * collector's busyness hint, capped at base * DWELL_MAX_MULT. */
static uint32_t dwell_for(int c)
{
    float mult = 1.0f + ch_act[c] / 40.0f          /* +1x per ~40 frames/dwell seen here */
                      + ch_weight[c] / 64.0f;       /* collector hint: 255 => +~4x */
    if (mult > DWELL_MAX_MULT) mult = DWELL_MAX_MULT;
    return (uint32_t)(HOP_MS * mult);
}

/* advance to the next channel this board covers (locks if its slice is 1 ch).
 * Folds the frames seen on the channel we are leaving into its activity EMA. */
static void hop_tick()
{
    int idx = assign_idx, total = assign_total;
    /* fold activity for the channel we are leaving */
    if (cur_ch >= CH_MIN && cur_ch <= CH_MAX) {
        uint16_t f = ch_frames[cur_ch]; ch_frames[cur_ch] = 0;
        ch_act[cur_ch] = ch_act[cur_ch] * 0.6f + (float)f * 0.4f;   /* EMA */
    }
    int next = cur_ch;
    for (int step = 0; step < CH_MAX; step++) {
        next = next + 1; if (next > CH_MAX) next = CH_MIN;
        if (covers(next, idx, total)) break;
    }
    /* if only one covered channel, next==cur_ch and we stay put (locked) */
    if (next != cur_ch) { cur_ch = (uint8_t)next; esp_wifi_set_channel(cur_ch, WIFI_SECOND_CHAN_NONE); }
    /* state: lock if slice has a single channel, else sniff */
    int covered = 0; for (int c = CH_MIN; c <= CH_MAX; c++) if (covers(c, idx, total)) covered++;
    cur_state = (covered <= 1) ? 2 : 1;
}

/* ============================================================================
 * SENSOR role: I2C target
 * ========================================================================== */
static uint8_t i2c_reply[REPORT_SIZE];   /* the Report, rebuilt on every POLL */

/* Build the current Report into i2c_reply (called from onReceive, i.e. on the
 * STOP after the coordinator's POLL command — so it is ready before the read). */
static void build_report()
{
    Report *r = (Report *)i2c_reply;
    memset(r, 0, sizeof(*r));
    r->magic = MESH_MAGIC;
    memcpy(r->mac, self_mac, 6);
    r->state = cur_state; r->ch = cur_ch;
    portENTER_CRITICAL(&ring_mux); r->hs_pending = (uint8_t)hs_count; portEXIT_CRITICAL(&ring_mux);
    r->up = millis() / 1000;
    static HsRec tmp;
    if (ring_pop(&tmp)) { r->has_hs = 1; memcpy(&r->hs, &tmp, sizeof(HsRec)); }
    uint8_t s = 0; for (int i = 0; i < REPORT_SIZE - 1; i++) s += i2c_reply[i];
    r->sum = s;
}

static void i2c_on_receive(int n)
{
    if (n <= 0) return;
    led_link_activity();                        /* the coordinator is talking to us */
    uint8_t cmd = Wire.read(); n--;
    if (cmd == CMD_POLL && n >= 2) {
        assign_idx   = Wire.read();
        assign_total = Wire.read(); n -= 2;
        if (assign_total < 1) assign_total = 1;
        /* trailing bytes are the collector's per-channel busyness hint (1..CH_MAX) */
        for (int c = CH_MIN; c <= CH_MAX && n > 0; c++, n--) ch_weight[c] = Wire.read();
    }
    while (Wire.available()) Wire.read();
    build_report();                             /* queue the reply for the read that follows */
}
static void i2c_on_request()
{
    Wire.write(i2c_reply, REPORT_SIZE);
}

static void sensor_setup()
{
    uint8_t addr = sensor_addr_for(self_mac);
    Wire.setBufferSize(REPORT_SIZE + 8);
    Wire.onReceive(i2c_on_receive);
    Wire.onRequest(i2c_on_request);
    Wire.begin(addr, I2C_SDA, I2C_SCL, 100000);
    build_report();                             /* have something valid queued from the start */
}

/* ============================================================================
 * COORDINATOR role: I2C controller + USB serial line protocol to the laptop
 * ========================================================================== */
static void hex_out(const uint8_t *b, int n) { for (int i = 0; i < n; i++) Serial.printf("%02x", b[i]); }

/* de-dup: a handshake is forwarded once (by bssid+sta+anonce) */
struct SeenHs { uint8_t key[12 + 32]; bool used; };
static SeenHs seen_hs[24];
static bool hs_is_new(const HsRec *r)
{
    uint8_t key[12 + 32]; memcpy(key, r->bssid, 6); memcpy(key + 6, r->sta, 6); memcpy(key + 12, r->anonce, 32);
    for (int i = 0; i < 24; i++) if (seen_hs[i].used && !memcmp(seen_hs[i].key, key, sizeof(key))) return false;
    for (int i = 0; i < 24; i++) if (!seen_hs[i].used) { seen_hs[i].used = true; memcpy(seen_hs[i].key, key, sizeof(key)); return true; }
    memcpy(seen_hs[0].key, key, sizeof(key)); return true;   /* table full: forward anyway */
}
static void forward_hs(const HsRec *r)
{
    if (!hs_is_new(r)) return;
    /* clamp lengths: a misbehaving/garbled sensor must never make hex_out read
     * past the fixed buffers (that would be an out-of-bounds load). */
    int sl = r->ssid_len > 32 ? 32 : r->ssid_len;
    int el = r->eapol_len > EAPOL_MAX ? EAPOL_MAX : (int)r->eapol_len;
    Serial.print("HS bssid="); hex_out(r->bssid, 6);
    Serial.print(" sta="); hex_out(r->sta, 6);
    Serial.print(" ssid="); hex_out(r->ssid, sl);
    Serial.printf(" ch=%d ver=%d anonce=", r->ch, r->ver); hex_out(r->anonce, 32);
    Serial.print(" snonce="); hex_out(r->snonce, 32);
    Serial.print(" mic="); hex_out(r->mic, 16);
    Serial.print(" eapol="); hex_out(r->eapol, el);
    Serial.print("\n");
}

/* discovered sensors */
struct Node { uint8_t addr; uint8_t mac[6]; uint8_t state, ch, hs; uint32_t up; uint8_t idx; bool online, valid; };
static Node nodes[32]; static int nnodes;

static Node *node_by_addr(uint8_t addr)
{
    for (int i = 0; i < nnodes; i++) if (nodes[i].addr == addr) return &nodes[i];
    if (nnodes >= 32) return nullptr;
    Node *n = &nodes[nnodes++]; memset(n, 0, sizeof(*n)); n->addr = addr; return n;
}

static bool i2c_probe(uint8_t addr) { Wire.beginTransmission(addr); return Wire.endTransmission() == 0; }

/* One POLL transaction: write [CMD_POLL, idx, total] with a STOP (so the slave's
 * onReceive fires and builds its Report), yield so the slave task runs, then read
 * the fixed Report. Validated by magic + checksum; retried a few times to ride
 * out timing jitter. On success updates the node and forwards any handshake. */
static bool i2c_poll(Node *n, uint8_t idx, uint8_t total)
{
    static Report rep;
    for (int attempt = 0; attempt < 3; attempt++) {
        Wire.beginTransmission(n->addr);
        Wire.write((uint8_t)CMD_POLL); Wire.write(idx); Wire.write(total);
        for (int c = CH_MIN; c <= CH_MAX; c++) Wire.write(ch_weight[c]);  /* cascade busyness */
        if (Wire.endTransmission(true) != 0) { delay(2); continue; }   /* STOP -> onReceive */
        delay(2);                                                      /* let the slave build its reply */
        if ((int)Wire.requestFrom((int)n->addr, REPORT_SIZE) != REPORT_SIZE) { delay(2); continue; }
        uint8_t *d = (uint8_t *)&rep; int got = 0;
        for (; got < REPORT_SIZE && Wire.available(); got++) d[got] = Wire.read();
        while (Wire.available()) Wire.read();
        if (got != REPORT_SIZE) continue;
        uint8_t s = 0; for (int i = 0; i < REPORT_SIZE - 1; i++) s += d[i];
        if (rep.magic != MESH_MAGIC || s != rep.sum) continue;         /* garbled/mistimed read */
        memcpy(n->mac, rep.mac, 6); n->state = rep.state; n->ch = rep.ch;
        n->hs = rep.hs_pending; n->up = rep.up; n->valid = true;
        led_link_activity();
        if (rep.has_hs) { static HsRec hbuf; memcpy(&hbuf, &rep.hs, sizeof(HsRec)); forward_hs(&hbuf); }
        return true;
    }
    return false;
}

static void coordinator_setup()
{
    /* the IDF I2C driver logs an error for every NACK/timeout; on a bus that is
     * scanned continuously that spams the serial line the laptop parses, so mute
     * it (probe results are handled by return value, not logs). */
    esp_log_level_set("i2c.master", ESP_LOG_NONE);
    /* MUST size the Wire buffer >= the largest reply we read. A POLL reads a
     * REPORT_SIZE (~400) byte reply; the default 128-byte buffer would be overrun
     * by requestFrom() (it does NOT clamp to bufferSize), corrupting the heap
     * (incl. the I2C lock) and crashing on the next transaction. */
    Wire.setBufferSize(REPORT_SIZE + 8);
    Wire.begin(I2C_SDA, I2C_SCL, 100000);
    Wire.setTimeOut(30);          /* ms: keep probes of absent addresses snappy */
    cur_state = 3;   /* coordinator */
}

static void coordinator_tick()
{
    /* runs only in the loop task (non-reentrant), so a static scratch record is
     * safe and keeps this 385-byte buffer off the 8 KB loop stack — a stack
     * local here overflowed the task and corrupted FreeRTOS once a sensor came
     * online and this path started running. */
    static HsRec r;

    /* 1. scan the sensor address range; mark who is online */
    for (int i = 0; i < nnodes; i++) nodes[i].online = false;
    for (uint8_t a = 0x10; a <= 0x4F; a++) {
        if (i2c_probe(a)) { Node *n = node_by_addr(a); if (n) n->online = true; }
    }
    int online_sensors = 0;
    for (int i = 0; i < nnodes; i++) if (nodes[i].online) online_sensors++;
    int total = online_sensors + 1;            /* + the coordinator itself */

    /* 2. poll each online sensor. One POLL both assigns its channel slice
     * (coordinator = idx 0, sensors = 1..N) and reads back status + one pending
     * handshake. */
    assign_total = (uint8_t)total; assign_idx = 0;
    int k = 1;
    for (int i = 0; i < nnodes; i++) {
        if (!nodes[i].online) continue;
        nodes[i].idx = (uint8_t)k;
        i2c_poll(&nodes[i], (uint8_t)k, (uint8_t)total);
        k++;
    }

    /* 3. drain our own local handshakes */
    while (ring_pop(&r)) { r.ch = cur_ch; forward_hs(&r); }

    /* 4. announce any newly-learned SSIDs */
    for (int i = 0; i < SSID_MAX; i++)
        if (ssids[i].used && !ssids[i].announced) {
            ssids[i].announced = true;
            Serial.print("SEEN bssid="); hex_out(ssids[i].bssid, 6);
            Serial.print(" ssid="); hex_out(ssids[i].ssid, ssids[i].len);
            Serial.printf(" ch=%d\n", ssids[i].ch);
        }

    /* 5. roster snapshot */
    Serial.printf("ROSTER n=%d chans=%d-%d\n", total, CH_MIN, CH_MAX);
    Serial.print("NODE mac="); hex_out(self_mac, 6);
    Serial.printf(" ch=%d state=coordinator hs=0 up=%lu\n", cur_ch, (unsigned long)(millis() / 1000));
    for (int i = 0; i < nnodes; i++) {
        if (!nodes[i].online) continue;
        /* a node that ACKs but hasn't returned a valid Report yet shows as "link" */
        const char *st = !nodes[i].valid ? "link"
                         : nodes[i].state == 2 ? "lock" : nodes[i].state == 3 ? "coordinator"
                         : nodes[i].state == 1 ? "sniff" : "boot";
        Serial.print("NODE mac="); hex_out(nodes[i].valid ? nodes[i].mac : (const uint8_t *)"\0\0\0\0\0\0", 6);
        Serial.printf(" ch=%d state=%s hs=%d up=%lu\n", nodes[i].ch, st, nodes[i].hs, (unsigned long)nodes[i].up);
    }
}

/* Downlink from the laptop: `DWELL w1,w2,...,w13` sets the per-channel busyness
 * hint (0..255 each, channels 1..CH_MAX) that weights smart dwell across the
 * whole mesh (used locally + cascaded to sensors in each POLL). */
static void parse_downlink(char *s)
{
    if (strncmp(s, "DWELL ", 6) != 0) return;
    char *p = s + 6;
    for (int c = CH_MIN; c <= CH_MAX && *p; c++) {
        ch_weight[c] = (uint8_t)atoi(p);
        char *comma = strchr(p, ','); if (!comma) break; p = comma + 1;
    }
}
static void coordinator_read_serial()
{
    static char line[160]; static int len = 0;
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c == '\n' || c == '\r') { if (len > 0) { line[len] = 0; parse_downlink(line); len = 0; } }
        else if (len < (int)sizeof(line) - 1) line[len++] = c;
    }
}

/* ============================================================================
 * Arduino entry points
 * ========================================================================== */
static uint32_t next_hop_at = 0, last_dir = 0;

void setup()
{
    Serial.begin(115200);
    pinMode(LED_PIN, OUTPUT);
    digitalWrite(LED_PIN, LED_OFF);
    delay(50);
#if defined(FORCE_ROLE_COORDINATOR)
    role = ROLE_COORDINATOR;
#elif defined(FORCE_ROLE_SENSOR)
    role = ROLE_SENSOR;
#else
    uint32_t t0 = millis(); while (!Serial && millis() - t0 < 2500) delay(50);
    role = Serial ? ROLE_COORDINATOR : ROLE_SENSOR;
#endif

    wifi_sniff_start();
    cur_ch = (uint8_t)slice_first(assign_idx, assign_total);
    esp_wifi_set_channel(cur_ch, WIFI_SECOND_CHAN_NONE);

    if (role == ROLE_COORDINATOR) { coordinator_setup(); Serial.println("LOG coordinator up"); }
    else                        sensor_setup();
}

void loop()
{
    uint32_t now = millis();
    /* smart dwell: stay on the current channel for dwell_for(cur_ch) ms */
    if ((int32_t)(now - next_hop_at) >= 0) { hop_tick(); next_hop_at = millis() + dwell_for(cur_ch); }

    if (role == ROLE_COORDINATOR) {
        coordinator_read_serial();
        if (now - last_dir >= 1000) { last_dir = now; coordinator_tick(); }
    }
    led_tick();
    delay(5);
}
