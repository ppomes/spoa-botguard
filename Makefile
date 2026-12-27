# spoa-botguard - prototype. Dependencies: libc, libm, libcrypto (OpenSSL >= 3.0).
CC      ?= gcc
WARN     = -std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2
HARDEN   = -fstack-protector-strong -fPIE
CFLAGS  ?= -O2 -g
# _FORTIFY_SOURCE needs optimization: without it glibc warns, which -Werror may
# turn into an error depending on the toolchain (a Debian build with
# DEB_BUILD_OPTIONS=noopt passes -O0).
ifeq (,$(findstring -O0,$(CFLAGS)))
HARDEN  += -D_FORTIFY_SOURCE=2
endif
LIBS     = -lcrypto -lm
SAN      = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer

CORE     = src/config.c src/ja3.c src/ja4.c src/engine.c src/proto.c src/replay.c
HDRS     = src/bg.h src/spop/spop_functions.h src/spop/spoe_types.h src/spop/mini-clist.h

all: botguard

botguard: $(CORE) src/main.c $(HDRS)
	$(CC) $(WARN) $(HARDEN) $(CFLAGS) -D_GNU_SOURCE -o $@ $(CORE) src/main.c -pie -Wl,-z,relro,-z,now $(LDFLAGS) $(LIBS)

# Installed under a name that says what it is: "botguard" alone is too short
# for a system-wide command. The Debian packaging (debian/) relies on this.
PREFIX  ?= /usr/local
install: botguard
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PREFIX)/bin
	install -m 755 botguard $(DESTDIR)$(PREFIX)/sbin/spoa-botguard
	install -m 755 tools/haproxy2events.py $(DESTDIR)$(PREFIX)/bin/spoa-botguard-haproxy2events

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
# SIGTERM sent under a flood, then the replay of a fixed event file.
test: tests/test_unit tests/fuzz_frames tests/test_pipeline botguard botguard-asan
	./tests/test_unit
	./tests/fuzz_frames 300000
	./tests/test_pipeline ./botguard-asan
	./tests/test_pipeline ./botguard
	./botguard-asan -c tests/replay/replay.conf -r tests/replay/events.txt -n 5 > tests/replay/report.out
	diff -u tests/replay/expected.txt tests/replay/report.out
	./botguard -c tests/replay/replay.conf -r tests/replay/events.txt -n 5 > tests/replay/report.out
	diff -u tests/replay/expected.txt tests/replay/report.out

# The log converter, then the replay of what it produced. Needs python3, which
# "make test" does not. With node, also the script that browsers run to get a
# token.
test-tools: botguard
	python3 tools/haproxy2events.py --method POST --path /api/login --path /order \
		--key-a-param user:/api/login --key-b-param shop:/order tests/replay/haproxy.log > tests/replay/events.out
	diff -u tests/replay/haproxy.events tests/replay/events.out
	./botguard -r tests/replay/haproxy.events > tests/replay/tools-report.out
	grep -q '^replay: 15 events, 0 line(s) skipped, 0 out of order$$' tests/replay/tools-report.out
	grep -q ' 1 refused by HAProxy$$' tests/replay/tools-report.out
	@if command -v node >/dev/null 2>&1; then node tests/challenge_js_test.js; \
	else echo "node not found: examples/stage4/challenge.js not tested"; fi

clean:
	rm -f botguard botguard-asan tests/test_unit tests/fuzz_frames tests/test_pipeline tests/replay/*.out

.PHONY: all install test test-tools clean
