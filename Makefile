# wifi-decrypt - WPA/WPA2-PSK pcap decryptor
# Only dependency: OpenSSL libcrypto (and pthreads). No external toolchain.

CC      ?= cc
SRC      = wifi-decrypt.c crypto.c store.c
WARN     = -Wall -Wextra -Wno-deprecated-declarations
# OpenSSL 3.0 marks the low-level HMAC/RC4/CMAC APIs deprecated; we use them
# deliberately, so silence just that class of warning.
CFLAGS  ?= -O3 -flto $(WARN)
LDLIBS   = -lcrypto -lpthread
BIN      = wifi-decrypt

.PHONY: all portable tsan clean
all: CFLAGS += -march=native
all: $(BIN)

# Build without -march=native for distributing a portable binary.
portable: $(BIN)

$(BIN): $(SRC) crypto.h store.h
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDLIBS)

# ThreadSanitizer build for verifying the decrypt pass has no data races.
tsan: $(SRC) crypto.h store.h
	$(CC) -O1 -g -fsanitize=thread $(WARN) -o $(BIN).tsan $(SRC) $(LDLIBS)

clean:
	rm -f $(BIN) $(BIN).tsan
