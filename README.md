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
```

Default output is `<input>.dec.pcap`. Both classic **pcap** and **pcapng**
inputs are accepted; output is always classic pcap with the same link-layer
type (radiotap is preserved) and timestamp precision.

Run `wifi-decrypt --help` for the full option list.

### What you get

* Protected **data** frames that could be decrypted are rewritten with the
  Protected bit cleared, the cipher header (CCMP/TKIP IV) and trailing MIC/ICV
  removed, and the FCS stripped (the radiotap FCS flag is cleared to match) —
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

### Captured handshakes — harvest now, crack later

`wifi-collector` writes **every complete 4-way handshake it sees** into the
store, cracked or not. Uncracked ones sit there as pending `HS` records until
you attack them with `wifi-decrypt --crack` (they are never auto-cracked). A
handshake is retired automatically once its PMK is known.

```sh
wifi-decrypt --keys            # lists pending/solved handshakes at the bottom
wifi-decrypt --crack -W /usr/share/wordlists                 # crack stored HS
wifi-decrypt --crack -W lists --rules best64.rule            # + rule mangling
wifi-decrypt --crack --mask '?u?l?l?l?l?d?d?d?d'             # + brute force
wifi-decrypt --crack handshakes.pcap -W lists                # also pull HS from a pcap
```

`--crack` attacks the handshakes already in the store **plus** any handshakes
found in the pcaps you pass on the command line (those are also saved to the
store). Candidates are tried in order of likelihood:

1. **stored PMKs** — instant, no cracking;
2. **built-in patterns** — the most common Wi-Fi passphrases (skip with `--no-patterns`);
3. **wordlists** — every file under each `-W` path, streamed;
4. **rules** — each `--rules` file is a hashcat-style rule set applied to every
   word (supported functions: `: l u c C t TN r d pN f { } $X ^X [ ] DN iNX oNX
   sXY @X zN ZN q k K *NM`); unknown functions skip that rule;
5. **mask** — `--mask` brute-forces with `?l ?u ?d ?s ?a ?b` and custom charsets
   `?1..?4` (set via `-1`..`-4`), e.g. `-1 '?l?d' --mask '?1?1?1?1?1?1?1?1'`.

Cracking is multithreaded (`-j`). Recovered PMKs and session keys land in the
store, so a later `wifi-decrypt capture.pcap` (no `-p`) decrypts straight away.
Handshakes are key material, so they live in the same 0600 store.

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
passthrough). Clear warnings are printed when:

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

What it does:

* **Sets up the interface** — switches it into monitor mode over nl80211 before
  capture and restores its previous mode on exit (skipped if it was already in
  monitor mode, or for `-r` replay).
* **Captures** from the interface via a raw `AF_PACKET` socket (radiotap /
  raw-802.11 / Prism), or replays a classic pcap with `-r` (for testing).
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
* **TUI** — full-screen live view: per-BSSID SSID, cipher, handshake/key state
  and beacon/encrypted/decrypted counts; a crack-progress line; the alert
  banner; and a scrolling event log. Press `q` to quit (also handles SIGINT).

Options: `-L`/`--list-interfaces` (show Wi-Fi interfaces, monitor support and
bands/channels, then exit), `-i` iface, `-r` pcap, `-W` wordlist dir, `-w` out dir, `--rotate S`,
`--patterns-only`, `--no-patterns`, `--store PATH` / `--no-store`, `-j N`,
`--no-tui`, `--speed X` (replay pacing). See `wifi-collector --help`.

Threading: a capture thread feeds a bounded ring; one processor thread parses,
decrypts and writes (single writer → ordered output); `-j` cracker threads
split the candidate space of the current handshake. Verified race-free under
ThreadSanitizer.

Same scope limits as `wifi-decrypt` (WPA/WPA2-PSK, CCMP/TKIP; no WPA3-SAE,
Enterprise, GCMP or management-frame protection). **Use only on networks you
own or are authorised to test.**
