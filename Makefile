# wifi-decrypt - WPA/WPA2-PSK pcap decryptor
# Only dependency: OpenSSL libcrypto (and pthreads). No external toolchain.

CC      ?= cc
COMMON   = crypto.c store.c dot11.c
# crack.c (rule/mask candidate engine) is used only by wifi-decrypt --crack.
DEC_SRC  = crack.c
# netlink80211.c (nl80211 interface listing) is only in wifi-collector; it also
# links crack.c for the shared percent-decode helper (wd_url_decode).
COLL_SRC = netlink80211.c crack.c
HDRS     = crypto.h store.h dot11.h netlink80211.h crack.h
WARN     = -Wall -Wextra -Wno-deprecated-declarations
# OpenSSL 3.0 marks the low-level HMAC/RC4/CMAC APIs deprecated; we use them
# deliberately, so silence just that class of warning.
CFLAGS  ?= -O3 -flto $(WARN)
LDLIBS   = -lcrypto -lpthread
BINS     = wifi-decrypt wifi-collector

.PHONY: all portable tsan clean
all: CFLAGS += -march=native
all: $(BINS)

# Build without -march=native for distributing portable binaries.
portable: $(BINS)

wifi-decrypt: wifi-decrypt.c $(COMMON) $(DEC_SRC) $(HDRS)
	$(CC) $(CFLAGS) -o $@ wifi-decrypt.c $(COMMON) $(DEC_SRC) $(LDLIBS)

wifi-collector: wifi-collector.c $(COMMON) $(COLL_SRC) $(HDRS)
	$(CC) $(CFLAGS) -o $@ wifi-collector.c $(COMMON) $(COLL_SRC) $(LDLIBS)

# ThreadSanitizer builds for verifying there are no data races.
tsan: wifi-decrypt.c wifi-collector.c $(COMMON) $(DEC_SRC) $(COLL_SRC) $(HDRS)
	$(CC) -O1 -g -fsanitize=thread $(WARN) -o wifi-decrypt.tsan wifi-decrypt.c $(COMMON) $(DEC_SRC) $(LDLIBS)
	$(CC) -O1 -g -fsanitize=thread $(WARN) -o wifi-collector.tsan wifi-collector.c $(COMMON) $(COLL_SRC) $(LDLIBS)

clean:
	rm -f $(BINS) wifi-decrypt.tsan wifi-collector.tsan
