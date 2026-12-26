# spoa-botguard - prototype. Dependencies: libc, libm, libcrypto (OpenSSL >= 3.0).
CC      ?= gcc
WARN     = -std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2
HARDEN   = -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
CFLAGS  ?= -O2 -g
LIBS     = -lcrypto -lm
SAN      = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer

CORE     = src/config.c src/ja3.c src/ja4.c src/engine.c src/proto.c
HDRS     = src/bg.h src/spop/spop_functions.h src/spop/spoe_types.h src/spop/mini-clist.h

all: botguard

botguard: $(CORE) src/main.c $(HDRS)
	$(CC) $(WARN) $(HARDEN) $(CFLAGS) -D_GNU_SOURCE -o $@ $(CORE) src/main.c -pie -Wl,-z,relro,-z,now $(LIBS)

# Same binary, instrumented (ASan + UBSan), to replay the bench.
botguard-asan: $(CORE) src/main.c $(HDRS)
	$(CC) $(WARN) -O1 -g $(SAN) -D_GNU_SOURCE -o $@ $(CORE) src/main.c $(LIBS)

tests/test_unit: $(CORE) tests/test_unit.c tests/frames.h $(HDRS)
	$(CC) $(WARN) -O1 -g $(SAN) -D_GNU_SOURCE -Isrc -o $@ $(CORE) tests/test_unit.c $(LIBS)

tests/fuzz_frames: $(CORE) tests/fuzz_frames.c tests/frames.h $(HDRS)
	$(CC) $(WARN) -O1 -g $(SAN) -D_GNU_SOURCE -Isrc -o $@ $(CORE) tests/fuzz_frames.c $(LIBS)

tests/test_pipeline: tests/test_pipeline.c tests/frames.h $(HDRS)
	$(CC) $(WARN) -O1 -g $(SAN) -D_GNU_SOURCE -Isrc -o $@ tests/test_pipeline.c

# Unit tests + deterministic fuzz of the frame decoder, under ASan/UBSan, then
# the event loop of both binaries against a burst of pipelined frames and a
# SIGTERM sent under a flood.
test: tests/test_unit tests/fuzz_frames tests/test_pipeline botguard botguard-asan
	./tests/test_unit
	./tests/fuzz_frames 300000
	./tests/test_pipeline ./botguard-asan
	./tests/test_pipeline ./botguard

clean:
	rm -f botguard botguard-asan tests/test_unit tests/fuzz_frames tests/test_pipeline

.PHONY: all test clean
