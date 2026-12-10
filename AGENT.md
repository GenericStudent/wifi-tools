# AGENT.md

Guidance for AI agents and contributors working in this repository. Keep it
current when you change how the project is built, structured, or invariants it
relies on.

## What this is

A small, fast WPA/WPA2-PSK toolkit in C. Two programs built from shared modules:

- **`wifi-decrypt`** — offline: takes a pcap/pcapng (or a directory of them),
  derives session keys from captured EAPOL 4-way handshakes, and writes a
  decrypted pcap. `--crack` recovers passphrases (wordlists / rules / masks /
  stored handshakes).
- **`wifi-collector`** — live: monitor-mode capture, handshake alerting, channel
  hopping, a full-screen TUI, and opportunistic cracking.

**The only runtime dependency is OpenSSL libcrypto (+ pthreads).** This is a
hard design constraint. Do **not** introduce libpcap, libnl, `iw`, or any new
library/toolchain — pcap/pcapng parsing, radiotap/PPI/Prism stripping, and
nl80211 are all implemented in-tree on purpose. OpenSSL 3.0's low-level
HMAC/RC4/CMAC APIs are used deliberately (hence `-Wno-deprecated-declarations`).

This is authorized security tooling for the maintainer's own lab/adapters.

## Build & test

```sh
make                 # both binaries, -O3 -flto -march=native
make portable        # same without -march=native
make tsan            # ThreadSanitizer builds (wifi-decrypt.tsan, wifi-collector.tsan)
make clean
```

- Builds must be **warning-clean** under `-Wall -Wextra`. (A lone
  `lto-wrapper: ... serial compilation` line from `make` is not a code warning.)
- There is no unit-test suite; verification is by running the binaries against
  the checked-in fixture **`wpa-Induction.pcap`** (SSID `Coherer`, pass
  `Induction`, radiotap) and cross-checking with `tshark`/`capinfos` when
  available.
- The threading paths matter: after touching anything concurrent, run under
  **TSAN** (`make tsan`, then `setarch -R ./<bin>.tsan ...` — `setarch -R`
  disables ASLR, which TSAN needs on this host). Keep it at **0 races**: the
  convention here is lock-free atomics for cross-thread flags (see the
  `g_quit` / `capture_done` / `crack_abort` fields) and a mutex for anything
  wider.
- Put scratch files (crafted pcaps, wordlists, captures) in the scratchpad or
  `/tmp`, never in the repo. Only `wpa-Induction.pcap` and `passwords/` belong
  in the tree.
- Privileged paths can't be exercised here without root: live capture, monitor
  mode, and nl80211 **set** operations (set-iftype, set-channel). Verify the
  unprivileged read paths and the logic by code review; say so when you can't
  run the privileged part. The interactive TUIs can be driven through a
  pseudo-terminal (`pty`) for testing.

## Module map

| File | Role |
|------|------|
| `wifi-decrypt.c` | offline decryptor + `--crack` engine, pcap/pcapng reader, threaded decrypt, directory scan |
| `wifi-collector.c` | live capture, TUI, channel hopper, alerting, collector-side cracking |
| `crypto.{c,h}` | PBKDF2/PMK, PTK (PRF/KDF), EAPOL MIC (MD5/SHA1/CMAC), CCMP, TKIP, CRC32 |
| `dot11.{c,h}` | 802.11 parse, link-layer offset + FCS (radiotap/PPI/Prism), radiotap/PPI channel, RSN/WPA IE |
| `store.{c,h}` | binary key store (CRC32, fixed records): NET/PMK/PTK/GTK + harvested handshakes |
| `crack.{c,h}` | hashcat-style rule engine, mask generator, thread-safe candidate pipeline, percent-decode |
| `netlink80211.{c,h}` | nl80211 generic-netlink client: list interfaces, monitor mode, set/list channels |
| `firmware/` | ESP32-C3 sensor-mesh firmware (PlatformIO/Arduino): promiscuous EAPOL sniff, I2C mesh, serves `wifi-collector --coordinator`. Not part of the C build; see `firmware/PROTOCOL.md` |

`COMMON = crypto.c store.c dot11.c`. `wifi-decrypt` also links `crack.c`;
`wifi-collector` links `netlink80211.c` + `crack.c` (the latter for the shared
`wd_url_decode`). Update the Makefile's `COMMON`/`DEC_SRC`/`COLL_SRC`/`HDRS`
when you add a file.

## Key invariants & domain facts (easy to get wrong)

- **PMK is per-SSID**, `PBKDF2(passphrase, SSID, 4096, 32)` — shared by every
  BSSID on that SSID. **PTK/GTK are per-association/BSSID.** The crack engine
  derives each PMK once per *unique SSID* (`cssid[]`), then tests it against all
  matching BSSID targets — never PBKDF2 per handshake. Preserve this.
- Unicast decrypt needs **M1 (ANonce) + M2 (SNonce + MIC)**; M3 adds the GTK for
  group frames; **M4 is not needed**.
- The key **store path comes from `$HOME`**. The collector needs root, so under
  `sudo` it writes `/root/.wifi-decrypt/keystore` while a user-run `wifi-decrypt`
  reads `~/...` — a common "no handshakes to crack" cause. The collector prints
  its resolved store path at startup and warns under sudo; keep that behavior.
- **Store format is extended backward-compatibly**: new counters are carved from
  header padding so old files still load. Don't bump the version or reorder
  fixed-size records without a migration. A bad CRC quarantines the file rather
  than aborting.
- `wd_store_cleanup` **drops solved handshakes** on save (the PMK is kept). So a
  handshake the collector already cracked won't appear to `--crack` later — by
  design.
- **Monitor mode**: `wifi_enter_monitor` sets the type down→monitor→up **and
  re-reads it** — Realtek `rtl88xxau` drivers (e.g. Alfa AC600/AWUS036AC) often
  ACK the nl80211 command without switching; the re-read makes that a clean
  failure ("capturing as-is") instead of silently capturing in managed mode.
  Single-stream (1x1) adapters like the AC600 also physically can't demodulate a
  2x2 MIMO / high-MCS data session, so they catch beacons but miss bulk data —
  a hardware limit, not a collector bug.
- **`wifi_set_channel` returns the real negative errno** (not a bare -1) so the
  caller prints why it failed instead of guessing "need root?". It tries the
  legacy `WIPHY_CHANNEL_TYPE` attribute, then falls back to the modern
  `CHANNEL_WIDTH`/`CENTER_FREQ1` pair that Realtek `rtl88xxau` needs. A channel
  set still fails if the interface isn't in monitor mode (no channel context) or
  if NetworkManager/wpa_supplicant keeps grabbing it — both are environment, not
  code: fix with monitor mode + `airmon-ng check kill`.
- **Channel display**: trust the AP's beacon (DS Parameter Set tag 3, or HT
  Operation tag 61 on 5 GHz) for the home channel and *lock* it (`freq_locked`);
  fall back to the radiotap/PPI or tuned frequency only when there's no beacon.
  Beacon-sourced channels are shown in `[brackets]` as a trust marker.
- **Adjacent-channel capture is expected, not a bug**: 2.4 GHz channels overlap
  (~20 MHz wide, 5 MHz apart), so a radio locked to one channel hears neighbours.
  `--strict-channel` (collector, only meaningful with `-c`) drops APs whose
  beacon confirms a *different* channel — gated by `net_off_channel()`, applied
  at the TUI table, the EAPOL handler, and the protected-data output. Only
  `freq_locked` (beacon-confirmed) APs are filtered; frames with no channel info
  can't be attributed and pass through.
- **Directory input** (`wifi-decrypt`) detects captures by **magic bytes**, not
  extension, and skips `*.dec.pcap` so it never reprocesses its own output. Keep
  per-file state reset (see the `n_nets`/`n_hss`/`hss_reset()` pattern) and free
  per-file allocations — the tool loops over many files in one process now.
- **Multi-file output** (`wifi-decrypt`): `-O`/`--out-dir` → one `.dec.pcap` per
  input (sub-tree mirrored); `-o` with >1 input → **merge** all decrypted frames
  into one pcap (`g_merge_mode`; the shared `g_merge_fp` is opened lazily by
  `run_decrypt_one` on the first frame and closed once in `main`); neither →
  `<input>.dec.pcap` beside each source. A merged pcap has one link type, fixed
  by the first contributor (`g_merge_lt`); a later file whose `g_out_linktype`
  differs is skipped and reported, not written. `run_decrypt_one` fills a
  `filestat_t` per file for the end-of-run summary.
- Output pcap clears the Protected bit, strips the cipher header + MIC/ICV + FCS,
  and keeps the input link type.
- **Whenever an FCS is stripped on output, clear the link header's FCS-present
  flag** via `dot11_clear_fcs_flag()` — radiotap (Flags `0x10`) *and* PPI
  (802.11-Common Flags `0x0001`). Miss this and a dissector treats 4 payload
  bytes as a phantom FCS, corrupting TCP/UDP length and checksums (IP header
  checksums still look fine, which hides it). Passthrough frames keep both their
  real FCS and the flag. Both rewrite sites need it: `process_record`
  (wifi-decrypt) and `decode_protected` (wifi-collector).
- **Never write an empty output pcap.** The output file is opened **lazily** on
  the first frame actually written (`run_decrypt_one`; collector `out_rotate`
  only runs from `out_write`), and `--out-dir` parent directories are created at
  that same moment — a capture that decrypts nothing leaves no `.dec.pcap` and no
  empty directory tree. A write/dir failure after decryption still returns
  non-zero even though frames were decrypted.
- **Collector `-o` raw capture**: `raw_write()` (called from `ring_push`, i.e.
  only the single capture/replay thread) copies every frame verbatim — link
  header + FCS, still encrypted — to one classic pcap *before* the ring's
  drop/truncation, so the dump is faithful and re-decryptable with `wifi-decrypt`.
  Opened lazily on the first frame with that frame's linktype; a later frame of a
  different linktype is skipped (one classic header can hold only one). Closed in
  `main` **after** the capture thread is joined, so no lock is needed.
- **Collector `-b`/`--bssid` filter**: `frame_bssid_wanted()` runs at the very
  top of `ring_push` (before `raw_write` and the ring), so non-matching frames
  never enter the pipeline — this *reduces* ring pressure/drops rather than
  capturing more. A frame matches if a target BSSID equals any of addr1/2/3, so
  beacons, to/from-AP data and the EAPOL handshake are all kept. Dropped frames
  bump `st_filtered`, shown in the TUI/exit stats only when a filter is set.
- **Collector `--coordinator DEV` (ESP sensor mesh)**: a reader thread
  (`coordinator_thread`) opens `DEV` (raw 115200 if it's a tty, plain read if a
  file/FIFO — handy for tests), splits on `\n`, and parses the line protocol in
  `firmware/PROTOCOL.md` (`ROSTER`/`NODE`/`SEEN`/`HS`/`LOG`; hex blobs, hex
  SSIDs). `coordinator_hs()` mirrors the live EAPOL path exactly: it fills `net_get`
  + `hs_get`, stores via `wd_store_put_hs`, then `try_known_pmks` or
  `enqueue_crack`. `net_t.from_coordinator` marks these nets. When one cracks (via
  the crack worker's `install_pmk_and_keys`, or inline on a stored-PMK hit) and a
  live `-i` is running, it raises `g_prompt_freq`/`g_prompt_ssid`; the main loop's
  `y`/`n` sets `g_pin_freq`, and `channel_hopper` parks on that freq while pinned
  (ignored under `-r`). The `eapol` field is the M2 packet **with its MIC
  zeroed** (same contract as `wd_store_put_hs`). All ESP/prompt state is under
  `g_lock` except the three `_Atomic int` freq flags. Test with a FIFO/file feed;
  `scratchpad/gen_hs.c` extracts a real `HS` line from a pcap via the dot11
  parser.

## TUI / threading conventions

- Collector: capture thread → bounded ring → processor thread + cracker pool +
  hopper thread; the TUI renders on the main thread and only reads shared state
  under `g_lock`. Never touch the terminal from a worker.
- `wifi-decrypt --crack` progress is interactive when stdin is a tty (↑/↓ select,
  space pause, `o` solo, `q` stop). Each SSID has its **own** candidate generator
  so pausing preserves position (a shared generator would skip candidates for a
  paused SSID — don't regress to that).
- Progress/alt-screen rendering is gated on `isatty`.
- **`q` sets `g_quit` in userspace only — it cannot interrupt a blocking
  syscall.** Any thread whose join gates shutdown must not park indefinitely in
  the kernel, or pressing `q` hangs at `pthread_join` (a signal like Ctrl-C
  still breaks out via `EINTR`, which masks the bug). `capture_live` sets
  `SO_RCVTIMEO` (250 ms) so its `recvfrom` loop re-checks `g_quit` on a quiet
  channel; treat `EAGAIN`/`EWOULDBLOCK`/`EINTR` as "retry", not error. Condvar
  waiters (processor on `r_ne`, crackers on `crack_cond`) are woken by the
  broadcasts in `on_sig`.

## Conventions

- C11, 4-space indent, terse multi-statement lines are common in hot loops —
  match the surrounding style rather than reformatting.
- Treat downloaded wordlists/pcaps as untrusted data: size-check, bounds-check,
  never trust a length field from the file.
- Keep `README.md` in step with user-facing changes (flags, TUI keys, behavior).
- Commit/PR attribution lines are provided by the harness at commit time; don't
  invent them here.
