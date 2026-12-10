# ESP sensor-mesh protocol

Two links, two framings:

```
  laptop  <--USB serial (text lines)-->  COORDINATOR esp  <--I2C bus (binary)-->  SENSOR esp (xN)
```

The **coordinator** is the one ESP plugged into the laptop over USB. Every other
board is a **sensor**, daisy-chained to the coordinator (and each other) by three
wires: **5V, GND, and the I2C bus (SDA + SCL)**. So the physical chain carries
5V + GND + SDA + SCL between boards.

All boards sniff 802.11 in promiscuous mode and reconstruct WPA/WPA2 4-way
handshakes. The coordinator collects every board's handshakes (its own directly,
the sensors' over I2C) and streams them to the laptop, which cracks them and can
lock its capture radio onto the resulting channel.

---

## 1. Laptop link — USB serial, 115200 8N1, text, one record per `\n`

The coordinator does nearly all the talking. Every line is ASCII. Binary blobs
are lowercase hex. SSIDs are hex too, so they may hold spaces or arbitrary bytes.
Unknown line types are ignored (in both directions), so the protocol can grow.

The laptop may send **one** uplink line, `DWELL` (smart dwell, see §3); the
coordinator ignores any other input.

| Line | Meaning |
|------|---------|
| `ROSTER n=<count> chans=<csv>` | **Begins a node snapshot.** Clears the collector's roster; the `NODE` lines that immediately follow refill it. `chans` is a human-readable summary of channel coverage. |
| `NODE mac=<hex12> ch=<n> state=<s> hs=<n> up=<secs>` | One board in the current snapshot. `state` is a short word (`coordinator`, `sniff`, `lock`, `boot`). `hs` = handshakes it has captured. `up` = seconds since its boot. |
| `SEEN bssid=<hex12> ssid=<hex> ch=<n>` | A network a board observed (from a beacon/probe). Advisory; informs the collector of BSSID→SSID/channel. |
| `HS bssid=<hex12> sta=<hex12> ssid=<hex> ch=<n> ver=<n> anonce=<hex64> snonce=<hex64> mic=<hex32> eapol=<hex>` | A complete 4-way handshake. `eapol` is the full 802.1X EAPOL-Key packet of message 2 (M2) **with its 16-byte MIC field already zeroed** (so the collector can recompute the MIC); `mic` is the MIC as captured. `ver` is the EAPOL key-descriptor version (1/2/3). This is exactly what `wifi-collector --coordinator` ingests, and matches what the live capture path stores. |
| `LOG <free text>` | Diagnostic; surfaced in the collector's log pane prefixed `esp:`. |

The coordinator emits a fresh `ROSTER` + `NODE` block about once a second, a `SEEN`
when a board first learns an SSID, and an `HS` the moment a handshake completes
(de-duplicated by BSSID+STA+ANonce so a handshake is sent once).

Downlink (laptop → coordinator):

| Line | Meaning |
|------|---------|
| `DWELL <w1>,<w2>,…,<w13>` | Smart-dwell hint: 13 comma-separated per-channel weights `0..255`, channels 1–13. The collector sends it ~every 2 s from how busy each channel is in its own capture. Higher weight ⇒ the mesh should dwell longer on that channel. |

---

## 2. Inter-ESP link — I2C, coordinator = I2C controller, sensors = I2C targets

- **Bus:** default SDA = GPIO3, SCL = GPIO4 (override with `-DI2C_SDA=` / `-DI2C_SCL=`), 100 kHz, external pull-ups **required** (4.7k to 3V3). GND shared. These two plus 5V and GND all sit on one side of the Super Mini (`5V · GND · 3V3 · GPIO4 · GPIO3 · GPIO2 · GPIO1 · GPIO0`), so the whole inter-board bus runs off a single header — convenient for stacking. Any two of GPIO0–4 work; GPIO2 is a boot strapping pin (must be high at reset — fine as I2C since the pull-up holds it high, but don't otherwise drive it low at boot), so GPIO3/GPIO4 are the clean default and leave GPIO0/1/2 spare. Avoid GPIO18/19 (USB) and GPIO20/21 (UART0).
- **Addressing (self-registration):** a sensor derives its 7-bit address from its
  MAC: `0x10 + (crc8(mac) % 0x40)` → range `0x10..0x4F`. The coordinator discovers
  sensors by scanning that range each cycle; any address that ACKs is online.
  (Two sensors can collide on one address — unlikely with a handful of boards;
  a future version can re-roll on repeated bus errors. Documented limitation.)
- **Channel division:** the coordinator counts online boards `N` (itself + sensors)
  and assigns each an index `k` in `0..N-1`. A board covers the 2.4 GHz channels
  `c` in `1..13` where `(c-1) % N == k`, hopping among them (dwell `HOP_MS`). When
  `N >= 13` each board's slice is a single channel — it is effectively **locked**.

### POLL transaction (one command, one fixed reply)

Each cycle the coordinator runs **one** transaction per online sensor:

1. **Write** `CMD_POLL(0x01) idx total w1 w2 … w13` **with a STOP**, then yield ~2 ms.
2. **Read** a fixed `REPORT` (≈400 B).

The write carries the sensor's channel-slice assignment (`idx` of `total`) plus
the 13 per-channel dwell weights (`w1..w13`, `0..255`) cascaded down from the
collector; the read returns status plus up to one pending handshake.

```
REPORT (packed, little-endian): magic[1]=0xA7  mac[6]  state[1]  ch[1]
    hs_pending[1]  up[4]  has_hs[1]  HSREC[]  sum[1]
HSREC (packed):  bssid[6] sta[6] ssid[32] ssid_len[1] ver[1] ch[1]
    anonce[32] snonce[32] mic[16] eapol_len[2] eapol[256]      (≈385 B)
```

- `sum` is the 8-bit sum of every preceding byte; the coordinator checks `magic`
  and `sum` and discards (then retries) any reply that fails — so a mistimed or
  garbled read is never acted on (the node shows as `link` until a valid REPORT
  arrives). `has_hs==1` means `HSREC` is valid; the coordinator forwards it to the
  laptop as an `HS` line (deduped by BSSID+STA+ANonce). `eapol` holds the M2
  EAPOL-Key packet with the MIC field zeroed. The Wire buffer on both sides is
  sized to `REPORT` + 8.

**Why a STOP, not a repeated start:** the arduino-esp32 3.x I2C *slave* only
dispatches its receive callback on a STOP, so the sensor must see the command
(and build its REPORT) in that callback *before* the subsequent read triggers the
request callback. A repeated-start read would fire the request callback first and
return stale data.

---

## 3. Smart dwell — busy channels get longer dwell, cascaded mesh-wide

A plain round-robin hop wastes time on dead channels. Smart dwell makes each
board linger on channels that carry traffic, driven by two signals:

1. **Local activity (every board, always on).** Each board counts the frames it
   sniffs per channel and folds them into a per-channel EMA (`ch_act`). Its dwell
   on channel `c` is `HOP_MS × (1 + ch_act[c]/40 + ch_weight[c]/64)`, capped at
   `DWELL_MAX_MULT×` the base. So even a lone board (or the coordinator before any
   `DWELL` arrives) already favours busy channels.
2. **Collector hint (cascaded).** The collector knows where the *real* networks of
   interest are from its own capture. It sends the coordinator a `DWELL` line
   (§1) of 13 weights ~every 2 s, normalised `0..255` by the busiest channel. The
   coordinator stores these in `ch_weight[]` and **cascades** them to every sensor
   in the next POLL write. Each sensor applies the same `dwell_for()` formula, so
   the whole mesh converges on the collector's priorities.

The cascade path is: **collector capture → `DWELL` serial → coordinator
`ch_weight[]` → POLL write → sensor `ch_weight[]` → `dwell_for()` on every board.**
Weights decay on the collector side (halved each send) so a channel that goes
quiet loses its boost within a few seconds.
