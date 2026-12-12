CC ?= cc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra
CPPFLAGS += -DUSERSPACE -I.

SRC = ml_kem.c \
      ml_kem_create_keys.c \
      ml_kem_encaps.c \
      ml_kem_decrypt.c \
      ml_kem_decaps_pool.c \
      ml_kem_encaps_pool.c \
      ml_kem_ntt_main.c \
      ml_kem_sha3.c \
      ml_kem_shake.c \
      keccak_1600.c \
      ml_kem_userspace_port.c

.PHONY: all test clean

all: test

test_api_userspace: $(SRC) test_api_userspace.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@

test: test_api_userspace
	./test_api_userspace

clean:
	rm -f test_api_userspace
