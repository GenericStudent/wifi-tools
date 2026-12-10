# wifi toolkit: wifi-decrypt + wifi-collector

Two programs sharing one set of modules (`crypto`, `store`, `dot11`):

* **`wifi-decrypt`** — offline: decrypt a capture with a known passphrase.
* **`wifi-collector`** — live: capture from a monitor interface, alert on EAPOL
  handshakes, recover the passphrase from wordlists/patterns, and write the
  decrypted traffic to hourly-rotated pcaps with a full-screen TUI.

Both reuse the same binary key store, so a passphrase/PMK recovered by the
collector is immediately usable by `wifi-decrypt`, and vice versa.

---

# wifi-decrypt

Decrypt a WPA/WPA2-PSK 802.11 capture with a known Wi-Fi passphrase and write a
new pcap in which the protected data frames appear **decrypted, as if the
network had never used encryption**. The SSID does not need to be known in
advance — every SSID seen in the capture (plus any you name) is tried, and the
one the passphrase matches is detected automatically from the EAPOL handshake.

It is the batch-file equivalent of Wireshark's built-in `wpa-pwd` decryption:
output decodes identically to Wireshark, frame for frame.

## Why C + OpenSSL

The only build and runtime dependency is **OpenSSL libcrypto** (plus pthreads),
which is already present on essentially every Linux box. No package manager, no
large toolchain, no vendored crates. libcrypto also gives hardware-accelerated
AES/SHA, so the hot path is fast. The pcap/pcapng reader is custom (mmap'd), so
libpcap is not needed either.

Rust or Go would be pleasant but each pulls a few hundred MB of toolchain; that
was explicitly not wanted here.

## Build

```sh
make            # optimized, -march=native (this machine)
make portable   # optimized, portable binary (no -march=native)
make tsan       # ThreadSanitizer build, for development
```

Produces `./wifi-decrypt`. Needs `libcrypto` headers (`libssl-dev` /
`openssl-devel`).

## Usage

```sh
# Simplest: passphrase + capture. SSID auto-detected.
wifi-decrypt -p 'mypassword' capture.pcap

# Try several passphrases at once (all are tried; the matching one is used)
wifi-decrypt -p oldpass -p newpass -p guestpass capture.pcap

# Passphrases with spaces/odd bytes: percent-encode them and pass --url-decode
# (e.g. 'spud3%20' -> the passphrase "spud3 " with a trailing space)
wifi-decrypt --url-decode -p 'spud3%20' capture.pcap

# Choose the output file
wifi-decrypt -p 'mypassword' capture.pcapng -o clear.pcap

# Keep only frames carrying IP (drop management, ARP, EAPOL, broadcast noise)
wifi-decrypt -p 'mypassword' capture.pcap -I -o ip-only.pcap

# Restrict / add candidate SSIDs (e.g. hidden SSID, or no beacon captured)
wifi-decrypt -p 'mypassword' -s HomeNet -s OfficeNet capture.pcap

# Use a raw 256-bit PMK instead of a passphrase
wifi-decrypt -k 0a1b...<64 hex>... capture.pcap

# List everything the key store has learned, by usefulness
wifi-decrypt --keys

# Recurse a directory of captures, writing results into a separate tree
wifi-decrypt -p 'mypassword' -O ./decrypted ./captures
```

Default output is `<input>.dec.pcap`. Both classic **pcap** and **pcapng**
inputs are accepted; output is always classic pcap with the same link-layer
type (radiotap is preserved) and timestamp precision.

**Directories as input.** Any input that is a directory is scanned
**recursively** for capture files. Files are recognised by their **magic
bytes** (pcap / pcapng), not their name, so `.cap`, `.pcap`, `.pcapng`, an odd
extension or none at all are all picked up, and non-captures are skipped.
Symlinks aren't followed, so the walk can't loop. Output of a multi-file run
goes one of three ways:

* **`-O`/`--out-dir DIR`** — one result per input at
  `DIR/<path-relative-to-the-input>.dec.pcap`, recreating the sub-tree (point
  `-O` at a directory *outside* the input so earlier results aren't rescanned).
* **`-o FILE`** — **merge** every decrypted frame from every input into one
  pcap. The file is opened on the first frame (an all-miss run writes nothing),
  with the link type of the first file that contributes; any later file whose
  output link type differs can't share one pcap header, so it's skipped and
  called out in the summary (use `--out-dir` for a mixed-link-type set).
* **neither** — each `<input>.dec.pcap` is written next to its source.

Every run ends with a per-file summary (decrypted / protected counts, skips)
and run totals. PMKs recovered or loaded from the store are shared across every
file in the run, and the store is saved once at the end. Directory input works
with `--crack` too (every capture found is harvested for handshakes).

Run `wifi-decrypt --help` for the full option list.

### What you get

* Protected **data** frames that could be decrypted are rewritten with the
  Protected bit cleared, the cipher header (CCMP/TKIP IV) and trailing MIC/ICV
  removed, and the FCS stripped (the radiotap/PPI FCS-present flag is cleared to
  match, so a dissector doesn't mistake payload for a frame check sequence) —
  so the payload starts cleanly at the LLC/SNAP header.
* Everything else (beacons, EAPOL, management, control, and any frame that
  could not be decrypted) passes through unchanged. Use `-d` to emit **only**
  the frames that were decrypted.
* Use `-I` / `--ip-only` to emit **only frames carrying IPv4/IPv6** — the
  decrypted (or already-cleartext) payload must be an RFC1042/SNAP IP packet.
  Management, control, ARP, EAPOL, STP and other non-IP frames are dropped. The
  run reports a `written:` count. Combine with `-d` to keep only decrypted IP.

Ciphers: **CCMP (AES)** and **TKIP**, pairwise and group. Mixed configurations
(e.g. CCMP pairwise + TKIP group) are handled.

## The key store — decrypt across captures

Deriving a session key needs the EAPOL 4-way handshake. But once derived, the
keys are remembered in a small binary store (default
`~/.wifi-decrypt/keystore`, mode 0600) and reused on later runs:

> **Running the collector with `sudo`?** The default store path comes from
> `$HOME`, which `sudo` sets to `/root` — so `sudo wifi-collector` writes
> `/root/.wifi-decrypt/keystore`, while `wifi-decrypt` run as your normal user
> reads `~/.wifi-decrypt/keystore` and finds nothing. The collector prints the
> absolute store path at startup (and warns under `sudo`). To share one store,
> either run both tools with `sudo`, or pass both the same `--store PATH`.

* **PMK** per SSID — skips the expensive PBKDF2 next time, and lets you decrypt
  **without re-supplying the passphrase**.
* **PTK** per (BSSID, station) and **GTK** per (BSSID, key-index) — if a later
  capture has protected frames but no handshake, the stored session keys are
  tried opportunistically. Every attempt is validated by the CCMP MIC / TKIP
  ICV, so a stale key fails cleanly rather than producing garbage.

This covers the case where the handshake was captured once and the same
association keeps going in later captures. After a station reconnects it
re-runs the handshake, so a fresh handshake must be captured — but then only
the stored **PMK** is needed, never the passphrase again.

The store is:

* **binary and fixed-record**, loaded straight into memory; CRC32-checked. A
  corrupt or wrong-version file is moved aside (`keystore.corrupt-<time>`) and a
  fresh one started — a bad store never blocks decryption.
* **self-maintaining**: every run merges new keys, sums decrypt counts, and
  runs cleanup (see below) before saving atomically (temp + fsync + rename,
  under `flock`).

### Cracking: on a normal decrypt, and "crack later" with `--crack`

Decrypting a capture now **attempts the passphrase automatically**. If the
handshakes in the file are not already unlocked by `-p`/`-k` or a stored PMK,
`wifi-decrypt` runs the full candidate pipeline (below) against them and
decrypts with whatever it recovers — so you can just point it at a capture and
a wordlist:

```sh
wifi-decrypt capture.pcap -W /usr/share/wordlists            # try the wordlist
wifi-decrypt capture.pcap -W lists --rules best64.rule       # + rule mangling
wifi-decrypt capture.pcap --mask '?u?l?l?l?l?d?d?d?d'        # + brute force
wifi-decrypt capture.pcap -p guess1 -p guess2 -W lists       # -p guesses first
```

`--crack` is for the **harvest-now, crack-later** workflow instead: it attacks
the handshakes `wifi-collector` saved into the store (plus any in pcaps you
list), **without** decrypting anything. `wifi-collector` writes every complete
4-way handshake it sees into the store, cracked or not; uncracked ones sit there
as pending `HS` records, and a handshake is retired once its PMK is known.

```sh
wifi-decrypt --keys            # lists pending/solved handshakes at the bottom
wifi-decrypt --crack -W /usr/share/wordlists                 # crack stored HS
wifi-decrypt --crack --mask '?u?l?l?l?l?d?d?d?d'             # + brute force
wifi-decrypt --crack handshakes.pcap -W lists                # also pull HS from a pcap
```

In both modes candidates are tried in order of likelihood:

1. **stored PMKs and any `-p` passphrases** — instant, no cracking;
2. **built-in patterns** — the most common Wi-Fi passphrases (skip with `--no-patterns`);
3. **wordlists** — every file under each `-W` path, streamed;
4. **rules** — each `--rules` file is a hashcat-style rule set applied to every
   word (supported functions: `: l u c C t TN r d pN f { } $X ^X [ ] DN iNX oNX
   sXY @X zN ZN q k K *NM`); unknown functions skip that rule;
5. **mask** — `--mask` brute-forces with `?l ?u ?d ?s ?a ?b` and custom charsets
   `?1..?4` (set via `-1`..`-4`), e.g. `-1 '?l?d' --mask '?1?1?1?1?1?1?1?1'`.

Cracking works **per SSID, not per handshake**: the PMK is `PBKDF2(passphrase,
SSID)`, so the expensive part is computed once per unique SSID and the result is
then checked against every BSSID advertising that SSID (the cheap PTK/MIC step).
Several APs on one SSID therefore cost the same key search as one. When stderr
is a terminal it shows a live progress bar **per SSID** (labelled `Nx APs`,
percentage through the candidate keyspace, or `CRACKED: <pass>` once solved), and
the results are grouped by SSID with a per-BSSID ✓/✗. Cracking is multithreaded
(`-j`).

Each SSID gets its own candidate stream, so when the view is interactive (stdin
is a terminal) you can steer the effort:

| Key | Action |
|-----|--------|
| `↑` / `↓` | move the selection |
| `space` | pause / resume the selected SSID |
| `o` | solo — pause every other SSID (press again to resume all) |
| `q` | stop cracking and report what's solved so far |

Pausing an SSID frees its CPU for the others and **preserves its position** — it
resumes exactly where it left off, never skipping candidates. So to throw the
whole machine at one target, select it and press `o`. Recovered PMKs and session
keys land in the
store, so a later `wifi-decrypt capture.pcap` (no `-p`) decrypts straight away.
Handshakes are key material, so they live in the same 0600 store. To skip
cracking on a normal decrypt, pass `--no-patterns` and no `-W`/`--mask`.
Wordlist entries (and `-p` values) can be percent-encoded with `--url-decode`.

Store commands:

```sh
wifi-decrypt --keys            # table sorted by decrypt count (most useful first)
wifi-decrypt --keys=csv        # same, machine-readable
wifi-decrypt --purge-unused    # drop keys that never decrypted anything
wifi-decrypt --purge-older 30  # drop keys unused for 30 days (PMKs included)
wifi-decrypt --forget Coherer  # drop by SSID, BSSID, or station MAC
wifi-decrypt --purge-all       # delete the store
wifi-decrypt --no-store ...    # ignore the store entirely for this run
wifi-decrypt --dry-run ...     # show what a purge would do, change nothing
```

Automatic cleanup each run (tunable): duplicate keys are merged, session keys
unused for `--max-age` days (default 90) expire, and at most `--max-per-pair`
PTKs per station are kept (default 4). PMKs never auto-expire — they stay valid
as long as the passphrase does.

## Performance

* Multithreaded (`-j N`, default = all cores). Pass 1 scans headers and
  collects the handshake sequentially; the bulk decryption is split into ~4 MiB
  chunks processed in parallel, each thread with its own cipher context and
  output buffer. Output is written in input order, so it is **byte-identical for
  any `-j`** (verified) and race-free (verified under ThreadSanitizer).
* Chunks are processed and written in waves, bounding extra memory to roughly
  `2 × threads × 4 MiB` regardless of capture size.
* Roughly **1 GB/s** on a 4-core desktop (CCMP, AES-NI).

## Reporting

To stderr: the networks seen (BSSID, SSID, cipher, WPA3 flagged), handshake
status, and frame counts (total / protected / decrypted / failed /
passthrough). When a handshake MIC verifies, a confirmation line names the
source and the SSID it matched — `PASSPHRASE OK: "<pass>" verified for SSID
"<ssid>"` for a `-p` passphrase, or `KEY OK: ...` for a stored or `-k` PMK
(green on a terminal, plain when redirected). Clear warnings are printed when:

* no EAPOL handshake was observed (can't derive keys);
* a handshake was seen but the MIC didn't verify for any candidate SSID
  (wrong passphrase);
* a WPA3-SAE network is present (a passphrase alone cannot decrypt it).

Exit status is non-zero when nothing could be decrypted.

## Scope / limitations

* **In**: WPA/WPA2 **Personal (PSK)**, CCMP and TKIP, pcap & pcapng, radiotap /
  raw-802.11 / PPI / Prism link layers.
* **Out**: WPA3-SAE, WPA/WPA2-Enterprise (802.1X — no PSK), GCMP-256, and
  802.11w protected management frames. These are detected and reported, not
  silently mis-handled.
* A stored PTK only applies while the station's association lasts (see above).
* You do **not** need all four handshake messages: the pairwise key (unicast
  decryption) needs only the ANonce (M1 or M3), the SNonce (M2) and one MIC
  frame — i.e. **M1+M2 is enough**. M3 is additionally required only for the
  **group** key (GTK), which decrypts broadcast/multicast frames; M4 is not
  needed. A capture missing M3 decrypts unicast fine but leaves group frames
  (reported as `failed`) undecryptable.

## How it works (brief)

1. **Scan** (pass 1): walk records, map BSSID→SSID from beacons/probe/assoc and
   RSN/WPA IEs, and copy out the EAPOL-Key frames.
2. **Keys**: PBKDF2 each candidate SSID→PMK (parallel, cached in the store);
   from each 4-way handshake derive the PTK (PRF-SHA1 / KDF-SHA256) and verify
   the EAPOL MIC (HMAC-MD5 / HMAC-SHA1 / AES-CMAC by key-descriptor version) —
   a MIC match confirms both the passphrase and the SSID. Unwrap the GTK from
   message 3 (AES key-unwrap or RC4).
3. **Decrypt** (pass 2, parallel): for each protected data frame pick the PTK
   (unicast) or GTK (group) and run CCMP (AES-CCM) or TKIP (per-packet key mix +
   RC4 + ICV), validated by the MIC/ICV, then rewrite the frame in the clear.

Files: `crypto.c/.h` (key derivation + ciphers over libcrypto),
`store.c/.h` (binary key store, incl. captured-handshake records),
`dot11.c/.h` (shared 802.11/radiotap parsing and frame ciphers),
`crack.c/.h` (rule + mask candidate engine for `--crack`),
`wifi-decrypt.c` (I/O, handshake, threading, CLI).

---

# wifi-collector

Live WLAN collector for **authorised** monitoring (your own lab, a permissioned
engagement, research/CTF). It captures 802.11 frames, raises a major alert on
every EAPOL 4-way handshake, recovers the passphrase by dictionary/pattern
attack, decrypts the traffic, and shows it all in a TUI.

```
wifi-collector -L                                               # list Wi-Fi interfaces
wifi-collector -i mon0 -W /usr/share/wordlists -w captures      # live
wifi-collector -r capture.pcap -W ./lists --no-tui              # replay (testing)
```

First, find a usable interface with `-L` / `--list-interfaces`, which prints each
Wi-Fi PHY, the interfaces on it, whether it supports **monitor mode**, and the
bands/channels it can operate on (queried directly over nl80211 generic netlink
— no `iw` or libnl dependency; falls back to a sysfs listing if netlink is
unavailable):

```
$ wifi-collector -L
phy0  driver=iwlwifi  monitor=yes
    interfaces: wlp2s0 (managed)
    2.4 GHz  ch 1-13  (2412-2472 MHz, 13 channels)
    5 GHz    ch 36,40,44,...,165  (5180-5825 MHz, 25 channels)
```

The collector **switches the interface into monitor mode itself** and restores
its previous mode on exit (it does this over nl80211, the same way `iw` would —
needs root / `CAP_NET_ADMIN`). If the interface was already in monitor mode it
is left as-is. So just point it at a managed interface:

```sh
sudo ./wifi-collector -i wlp2s0 -W /usr/share/wordlists
```

**Channels.** A monitor interface only hears the one channel it is tuned to, so
by default the collector **hops** across every channel the card supports,
`--dwell` ms each (250 by default). Scope the hop to a band with `--band`, or
pin a single channel with `-c`:

```sh
sudo ./wifi-collector -i wlp2s0                      # hop all bands (discovery)
sudo ./wifi-collector -i wlp2s0 --band 5             # hop 5 GHz channels only
sudo ./wifi-collector -i wlp2s0 --channels 1,6,36,149 # hop only this set
sudo ./wifi-collector -i wlp2s0 -c 36                # lock to channel 36 (5180 MHz)
sudo ./wifi-collector -i wlp2s0 -c 2437              # lock to 2437 MHz (channel 6)
```

The TUI's **`CH` / `FREQ` columns** show each AP's channel and centre frequency.
The value is taken from the AP's **own beacon** (the DS Parameter Set, or the
HT Operation IE on 5 GHz), which states its home channel — so it stays put
instead of flickering as the radio hops past on adjacent channels. A channel in
**brackets** (e.g. `[6]`) came from a beacon and is trustworthy; a **bare**
number is a best-effort guess for an AP seen only in data frames (no beacon
captured), taken from the radiotap/PPI channel or the tuned frequency. Handy for spotting a target's channel during a
sweep, then pinning it with `-c`. `--channels` takes channel numbers or MHz, so
you can watch a few known APs at once instead of the whole band. The AP table
is **sorted by activity** (beacon + encrypted-frame counts, most active on top),
with hysteresis so near-tied rows don't flicker in and out of position.

**`--smart-dwell`** makes the hopper linger longer on channels that carried more
traffic last cycle (up to 4× the base `--dwell`), while still visiting every
channel each cycle so quiet ones stay tracked — you spend time where the action
is without going blind to the rest of the band.

**`--strict-channel`** (only with `-c`) hides and drops APs whose own beacon says
they live on a *different* channel than the one you locked to. In the 2.4 GHz
band channels are ~20–22 MHz wide but spaced only 5 MHz apart, so a radio parked
on channel 2 still hears channel-1/3 neighbours bleeding in — that's normal
physics, not a bug, and by default those APs appear (with their true,
beacon-sourced `[channel]`) and their traffic is collected. `--strict-channel`
restricts the collector to the locked channel: any AP whose beacon confirms a
different channel is removed from the TUI, its handshakes are ignored, and its
frames are left out of the output pcap. Frames with no channel information (bare
data frames, no beacon seen) can't be attributed and still pass through.

To **reliably catch a specific AP's handshake**, lock (`-c`) to that AP's
channel — while hopping you only hear a channel during its dwell, so a
reconnect on another channel can be missed. Use `-L` or a scanner to find the
AP's channel. (You also can't sniff with the same radio you're associated
with — use a second adapter, or a different device, to force the reconnect.)
The TUI header shows the current capture frequency.

What it does:

* **Sets up the interface** — switches it into monitor mode over nl80211 before
  capture and restores its previous mode on exit (skipped if it was already in
  monitor mode, or for `-r` replay).
* **Captures** from the interface via a raw `AF_PACKET` socket (radiotap /
  raw-802.11 / Prism), or replays a capture with `-r` (for testing) — classic
  **pcap** or **pcapng**, including a `mergecap` of many files with mixed link
  types (e.g. radiotap + PPI): each packet is decoded with its own interface's
  link type, so every interface in the merge is processed and decrypted.
* **Alerts** — a bright banner + log line the moment a complete EAPOL 4-way
  handshake is observed for any BSSID/station.
* **Recovers keys** — each captured handshake is run, across a cracker thread
  pool (`-j`), against: (1) PMKs already in the shared store (instant, no
  cracking); (2) a built-in list of the most common Wi-Fi passphrases, most
  likely first; (3) every file in the `-W` wordlist directory, streamed. The
  recovered PMK and session keys are written to the shared store. **Every
  complete handshake is also saved** (cracked or not), so one left uncracked
  now can be attacked later with `wifi-decrypt --crack` (see above).
* **Decrypts + writes** — decrypted data frames are written to
  `-w <dir>/wifi-<timestamp>.pcap`, **rotated every hour** (`--rotate S`).
  Protected frames seen *before* the key is recovered are buffered and
  retro-decrypted the instant the crack lands, so nothing between the handshake
  and the crack is lost (buffer capped, oldest dropped under pressure).
* **Raw capture (`-o FILE`)** — optionally save the *whole* raw, still-encrypted
  capture (every frame verbatim, link header and FCS intact) to a single pcap,
  independent of cracking or `--strict-channel`. The frame bytes are written
  before the ring's drop/truncation, so the dump is a faithful copy you can
  decrypt (or re-crack) later with `wifi-decrypt <file>`. The file is opened on
  the first frame using its linktype (so nothing is created if no frame arrives).
* **BSSID filter (`-b`/`--bssid MAC`)** — keep only frames involving the given
  BSSID(s) and drop the rest at capture time, before they reach the ring, the
  `-o` raw capture, or the processor. Repeatable, or a comma list
  (`-b aa:bb:.. ,cc:dd:..`). A frame is kept if the BSSID appears in any of its
  addresses (RA / TA / BSSID), so beacons, data to/from the AP and the EAPOL
  handshake are all retained. Because far fewer frames are enqueued, the target's
  frames are much less likely to be dropped under a busy-air flood — useful when
  a single AP is the target even on a locked channel. The TUI header and the
  exit line show a `filtered=` count.
* **ESP sensor mesh (`--coordinator DEV`)** — ingest handshakes, channels and SSIDs
  from a mesh of ESP32 boards that sniff the 2.4 GHz band in parallel (see
  [`firmware/`](firmware/)). `DEV` is the serial port of the one ESP plugged into
  the laptop (e.g. `/dev/ttyACM0`); it polls the other boards over I2C and
  forwards every complete handshake. The collector cracks each handshake (and
  keys it instantly from a stored PMK when it can), stores it for `--crack`, and
  shows a **mesh** panel in the TUI: online board count and each board's
  channel / state / handshake count. When a mesh handshake cracks, the TUI
  offers to **pin local collection onto that AP's channel** — press `y` to lock
  (the hopper parks there), `n` to keep hopping. Additive to a live `-i` (or `-r`
  replay) run. The handshake bytes match the live path exactly, so the same
  cracking and opportunistic-decryption machinery applies.
* **TUI** — full-screen live view: per-BSSID SSID, cipher, handshake/key state
  and beacon/encrypted/decrypted counts; a crack-progress line; the alert
  banner; and a scrolling event log. Press `q` to quit (also handles SIGINT).

Options: `-L`/`--list-interfaces` (show Wi-Fi interfaces, monitor support and
bands/channels, then exit), `-i` iface, `-c`/`--channel` (lock channel/freq),
`--band` (scope hopping), `--dwell` (hop dwell ms), `-b`/`--bssid MAC` (keep
only these BSSIDs), `-r` pcap, `-W` wordlist dir,
`--url-decode` (percent-decode wordlist entries), `-w` out dir,
`-o`/`--raw-out FILE` (save the whole raw encrypted capture),
`--coordinator DEV` (ingest from an ESP sensor mesh), `--strict-channel`
(with `-c`, drop off-channel neighbours), `--rotate S`,
`--patterns-only`, `--no-patterns`, `--store PATH` / `--no-store`, `-j N`,
`--no-tui`, `--speed X` (replay pacing). See `wifi-collector --help`.

Threading: a capture thread feeds a bounded ring; one processor thread parses,
decrypts and writes (single writer → ordered output); `-j` cracker threads
split the candidate space of the current handshake. Verified race-free under
ThreadSanitizer.

Same scope limits as `wifi-decrypt` (WPA/WPA2-PSK, CCMP/TKIP; no WPA3-SAE,
Enterprise, GCMP or management-frame protection). **Use only on networks you
own or are authorised to test.**
