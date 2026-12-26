/* Deterministic fuzz (random mutations with a fixed seed) of the frame decoder
 * and, through it, of the fingerprint computation and the engine. No
 * dependencies: a minimal safety net under ASan/UBSan, not a replacement for a
 * real coverage-guided fuzzer. GPL v2 or later. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg.h"
#include "frames.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void)
{
	rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
	return rng_state;
}

int main(int argc, char **argv)
{
	unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 100000;
	struct bg_config cfg;
	struct bg_engine *e;
	struct fb seeds[5];
	char out[BG_MAX_REPLY];
	unsigned long acks = 0, discons = 0, closes = 0;

	bg_config_defaults(&cfg);
	bg_config_set(&cfg, "token_secret", "fuzz");
	e = bg_engine_new(&cfg);
	if (!e)
		return 1;
	fb_hello(&seeds[0], 0);
	fb_check(&seeds[1], 5, "203.0.113.9", "Mozilla/5.0 Chrome/120", "1.1", "h2", "alice", "42",
	         "v1.9999999999.00ff.0123456789abcdef.0000000000000000000000000000000000000000000000000000000000000000");
	fb_report(&seeds[2], 6, 401, "203.0.113.9", "ada70206e40642a3e4461f35503241d5", "alice", "42");
	fb_init(&seeds[3], SPOE_FRM_T_HAPROXY_DISCON, 0, 0);
	fb_str(&seeds[3], "message", "bye");
	fb_init(&seeds[4], SPOE_FRM_T_HAPROXY_NOTIFY, 7, 1);
	fb_msg(&seeds[4], "fingerprint", 7);
	fb_int(&seeds[4], "tls_ver", 771);
	fb_str(&seeds[4], "tls_ciphers", T_CIPHERS);
	fb_str(&seeds[4], "tls_exts", T_EXTS);
	fb_str(&seeds[4], "tls_groups", T_GROUPS);
	fb_str(&seeds[4], "tls_ecfmt", "0-1-2");
	fb_str(&seeds[4], "tls_proto", "TLSv1.3");
	fb_str(&seeds[4], "alpn", "h2");

	for (unsigned long it = 0; it < iters; it++) {
		struct bg_conn_state st;
		/* exact-size heap copy: any read overrun is caught by ASan */
		const struct fb *seed = &seeds[rnd() % 5];
		size_t len = fb_len(seed), outlen;
		char *frame;
		int ret;

		bg_conn_state_init(&st);
		st.hello_done = (rnd() % 8) != 0;
		switch (rnd() % 6) {
		case 0: len = rnd() % (len + 1); break;            /* truncation */
		case 1: len = rnd() % 64; break;                    /* short noise */
		default: break;
		}
		frame = malloc(len ? len : 1);
		if (len <= fb_len(seed))
			memcpy(frame, seed->buf, len);
		else /* noise longer than the seed: every byte comes from the generator */
			for (size_t i = 0; i < len; i++) frame[i] = (char)rnd();
		if (rnd() % 6 == 1)
			for (size_t i = 0; i < len; i++) frame[i] = (char)rnd();
		else
			for (unsigned m = (unsigned)(rnd() % 6); m > 0 && len; m--) {
				size_t pos = rnd() % len;

				switch (rnd() % 4) {
				case 0: frame[pos] = (char)rnd(); break;
				case 1: frame[pos] = (char)0xff; break;   /* long varint, invalid type */
				case 2: frame[pos] ^= (char)(1 << (rnd() % 8)); break;
				default: frame[pos] = (char)(rnd() % 4 ? 0xf0 | (rnd() & 15) : 0); break;
				}
			}
		ret = bg_proto_handle(e, &st, frame, len, out, sizeof(out), &outlen, 100 + it / 5000, 1000);
		if (ret == 0 && outlen > 4) acks++;
		else if (ret == 1) discons++;
		else if (ret < 0) closes++;
		if (outlen > sizeof(out)) { fprintf(stderr, "reply too long\n"); return 1; }
		free(frame);
	}
	printf("fuzz: %lu frames, %lu normal replies, %lu DISCONNECT, %lu closes, checks=%llu\n",
	       iters, acks, discons, closes, (unsigned long long)bg_engine_stats(e)->checks);
	bg_engine_free(e);
	return 0;
}
