# FurlPay Q-SHIELD Native C11 PQC Benchmark (OpenSSL 3.5.5+)
CC ?= gcc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Werror
LDFLAGS = -lcrypto -lm

all: pqc_bench

pqc_bench: pqc_bench.c
	$(CC) $(CFLAGS) pqc_bench.c -o pqc_bench $(LDFLAGS)

run: pqc_bench
	./pqc_bench

clean:
	rm -f pqc_bench
