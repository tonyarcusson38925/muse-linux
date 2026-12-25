CC      ?= gcc
CFLAGS  := -O2 -fPIC -Wall -Wextra -Werror -std=c11
LDFLAGS := -shared

OPUS_CFLAGS   := $(shell pkg-config --cflags opus)
OPUS_LIBS     := $(shell pkg-config --libs opus)
CRYPTO_CFLAGS := $(shell pkg-config --cflags libcrypto)
CRYPTO_LIBS   := $(shell pkg-config --libs libcrypto)

.PHONY: all clean

all: libmuse_opus.so libmuse_noise.so

libmuse_opus.so: muse_opus.c
	$(CC) $(CFLAGS) $(OPUS_CFLAGS) $(LDFLAGS) -o $@ $< $(OPUS_LIBS)

libmuse_noise.so: muse_noise.c
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) $(LDFLAGS) -o $@ $< $(CRYPTO_LIBS)

clean:
	rm -f libmuse_opus.so libmuse_noise.so
