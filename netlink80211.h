/* netlink80211.h - enumerate Wi-Fi interfaces and their channels via nl80211.
 *
 * Dependency-free: talks generic netlink to the kernel directly (the same
 * interface `iw` uses), so it needs neither libnl nor the iw binary. */
#ifndef WD_NETLINK80211_H
#define WD_NETLINK80211_H

/* Print the wireless interfaces and the bands/channels each PHY can operate on
 * to stdout. Returns 0 on success, -1 if nl80211 could not be queried (in which
 * case a best-effort /sys fallback listing is printed). */
int wifi_list_interfaces(void);

/* Ensure interface `ifname` is in monitor mode. On success returns 0 and:
 *   *changed = 1 if we switched it (0 if it was already in monitor mode),
 *   *saved   = an opaque token for its previous mode, to pass to
 *              wifi_restore_iftype() later.
 * Returns -1 on failure (not a Wi-Fi interface, or no permission). Needs root
 * / CAP_NET_ADMIN to actually change the mode. Switching takes the link down,
 * changes the type over nl80211, and brings it back up. */
int wifi_enter_monitor(const char *ifname, int *changed, int *saved);

/* Restore the interface to the mode recorded in `saved` (from
 * wifi_enter_monitor). Returns 0 on success, -1 otherwise. */
int wifi_restore_iftype(const char *ifname, int saved);

/* Bands, for scoping channel hopping. */
enum { WIFI_BAND_ANY = 0, WIFI_BAND_24 = 1, WIFI_BAND_5 = 2, WIFI_BAND_6 = 3 };

/* Tune the interface to the given centre frequency (MHz, 20 MHz no-HT).
 * Needs root / CAP_NET_ADMIN. Returns 0 on success, -1 otherwise. */
int wifi_set_channel(const char *ifname, int freq_mhz);

/* Fill out[] with the enabled frequencies (MHz) the interface's PHY supports,
 * optionally restricted to one band (WIFI_BAND_*; ANY = all). Returns the count
 * written, or -1 if the interface/PHY could not be queried. */
int wifi_list_freqs(const char *ifname, int band, int *out, int max);

/* Interpret a user value as a channel number or a frequency: values >= 2400 are
 * taken as MHz already; 1..14 map to 2.4 GHz; other small values to 5 GHz
 * (5000 + ch*5). Returns 0 on an unrecognised value. */
int wifi_chan_to_freq(int chan_or_freq);

#endif
