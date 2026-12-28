/* Unit tests for spoa-botguard (JA3, hashing, counters, score, token, SPOP).
 * GPL v2 or later. Build with -fsanitize=address,undefined. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg.h"
#include "frames.h"

static int failures, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static struct bg_str S(const char *s) { struct bg_str r = { s, strlen(s) }; return r; }

static void test_ja3(void)
{
	struct bg_md *md = bg_md_new();
	char fp[BG_FP_HEX_LEN + 1];
	static char big[BG_MAX_TLS_FIELD + 2];

	CHECK(md != NULL);
	/* Vectors published in the README of the JA3 project (salesforce/ja3). */
	CHECK(bg_ja3(md, 769, S("47-53-5-10-49161-49162-49171-49172-50-56-19-4"), S("0-10-11"),
	             S("23-24-25"), S("0"), fp) == 0);
	CHECK(strcmp(fp, "ada70206e40642a3e4461f35503241d5") == 0);
	CHECK(bg_ja3(md, 769, S("4-5-10-9-100-98-3-6-19-18-99"), S(""), S(""), S(""), fp) == 0);
	CHECK(strcmp(fp, "de350869b8c85de67a350c8d186f11e6") == 0);
	/* Everything empty: MD5("771,,,,") can still be computed. */
	CHECK(bg_ja3(md, 771, S(""), S(""), S(""), S(""), fp) == 0);
	CHECK(strlen(fp) == 32);

	/* Invalid lists: no fingerprint. */
	CHECK(bg_ja3(md, 771, S("47-53-"), S(""), S(""), S(""), fp) == -1);
	CHECK(fp[0] == '\0');
	CHECK(bg_ja3(md, 771, S("-47"), S(""), S(""), S(""), fp) == -1);
	CHECK(bg_ja3(md, 771, S("47--53"), S(""), S(""), S(""), fp) == -1);
	CHECK(bg_ja3(md, 771, S("47,53"), S(""), S(""), S(""), fp) == -1);
	CHECK(bg_ja3(md, 771, S("47"), S("0-1x"), S(""), S(""), fp) == -1);
	CHECK(bg_ja3(md, -1, S("47"), S(""), S(""), S(""), fp) == -1);
	CHECK(bg_ja3(md, 70000, S("47"), S(""), S(""), S(""), fp) == -1);
	memset(big, '1', sizeof(big) - 1);
	CHECK(bg_ja3(md, 771, S(big), S(""), S(""), S(""), fp) == -1); /* too long */
	big[BG_MAX_TLS_FIELD] = '\0';
	CHECK(bg_ja3(md, 771, S(big), S(""), S(""), S(""), fp) == 0);  /* right at the limit */
	bg_md_free(md);
}

/* Vectors published in technical_details/JA4.md of the FoxIO-LLC/ja4 repository. */
#define J4_CIPHERS "4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53"
#define J4_EXTS    "27-0-51-16-17513-23-45-13-5-35-18-43-65281-11-10-21"
#define J4_SIGALGS "1027-2052-1025-1283-2053-1281-2054-1537"

static void test_ja4(void)
{
	struct bg_md *md = bg_md_new();
	char fp[BG_FP_MAX + 1];
	struct bg_ja4_in in;

	/* exact JA4: all fields provided (possible with HAProxy >= 3.2, not with 2.8) */
	memset(&in, 0, sizeof(in));
	in.hello_ver = 771;
	in.has_versions = true; in.versions = S("2570-772-771"); /* GREASE, 1.3, 1.2 */
	in.ciphers = S("2570-" J4_CIPHERS);                      /* GREASE ignored */
	in.exts = S(J4_EXTS "-6682");
	in.alpn = S("h2");
	in.has_sigalgs = true; in.sigalgs = S(J4_SIGALGS);
	CHECK(bg_ja4(md, &in, fp) == 0);
	CHECK(strcmp(fp, "t13d1516h2_8daaf6152771_e5627efa2ab1") == 0);

	/* without signature algorithms: value published for this case (= our "ja4ns") */
	in.has_sigalgs = false;
	CHECK(bg_ja4(md, &in, fp) == 0);
	CHECK(strcmp(fp, "t13d1516h2_8daaf6152771_6d807ffa2a79") == 0);

	/* the order of extensions and ciphers makes no difference (that is the point) */
	in.exts = S("21-10-11-65281-43-18-35-5-13-45-23-17513-16-51-0-27");
	in.ciphers = S("53-47-157-156-49172-49171-52392-52393-49200-49196-49199-49195-4867-4866-4865");
	CHECK(bg_ja4(md, &in, fp) == 0);
	CHECK(strcmp(fp, "t13d1516h2_8daaf6152771_6d807ffa2a79") == 0);

	/* supported_versions not provided: negotiated version, for lack of better */
	in.has_versions = false; in.neg_proto = S("TLSv1.3");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp, "t13d1516h2_", 11) == 0);
	in.neg_proto = S("TLSv1.2");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp, "t12d", 4) == 0);
	/* no extension 43: header version; no SNI: "i"; no ALPN: "00" */
	in.exts = S("11-10-35"); in.alpn = S(""); in.neg_proto = S("TLSv1.3");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp, "t12i150300_", 11) == 0);
	/* ALPN: "http/1.1" -> h1; non-alphanumeric byte -> hex */
	in.alpn = S("http/1.1");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp + 8, "h1_", 3) == 0);
	in.alpn = S("\xab\xcd");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp + 8, "ad_", 3) == 0);
	in.alpn = S("a");
	CHECK(bg_ja4(md, &in, fp) == 0 && strncmp(fp + 8, "aa_", 3) == 0);
	/* empty lists: all-zero digests */
	in.ciphers = S(""); in.exts = S("");
	CHECK(bg_ja4(md, &in, fp) == 0);
	CHECK(strcmp(fp, "t12i0000aa_000000000000_000000000000") == 0);
	/* invalid or oversized inputs */
	in.ciphers = S("70000");
	CHECK(bg_ja4(md, &in, fp) == -1 && fp[0] == '\0');
	in.ciphers = S("47-x");
	CHECK(bg_ja4(md, &in, fp) == -1);
	in.ciphers = S("47--53");
	CHECK(bg_ja4(md, &in, fp) == -1);
	{
		static char many[4 * 300 + 1];
		for (int i = 0; i < 300; i++) memcpy(many + 4 * i, i < 299 ? "100-" : "100", i < 299 ? 4 : 3);
		in.ciphers = S(many);
		CHECK(bg_ja4(md, &in, fp) == -1); /* more than 256 values */
	}
	bg_md_free(md);
}

static void test_siphash(void)
{
	uint8_t key[16], in[15];

	for (int i = 0; i < 16; i++) key[i] = (uint8_t)i;
	for (int i = 0; i < 15; i++) in[i] = (uint8_t)i;
	/* Vector from the SipHash paper (Aumasson, Bernstein), appendix A. */
	CHECK(bg_siphash(key, in, 15) == 0xa129ca6149be45e5ULL);
	CHECK(bg_siphash(key, in, 0) == 0x726fdb47dd0e0e31ULL);
}

static void mkreq(struct bg_request *r, unsigned ip, const char *ua, const char *ver,
                  const char *alpn, const char *ka, const char *kb)
{
	memset(r, 0, sizeof(*r));
	r->src[0] = 198; r->src[1] = 51; r->src[2] = (uint8_t)(ip >> 8); r->src[3] = (uint8_t)ip;
	r->src_len = 4;
	r->has_tls_ver = true; r->tls_ver = 771;
	r->tls_proto = S("TLSv1.3");
	r->ciphers = S(T_CIPHERS); r->exts = S(T_EXTS); r->groups = S(T_GROUPS); r->ecfmt = S("0");
	r->ua = S(ua); r->http_ver = S(ver); r->alpn = S(alpn);
	r->key_a = S(ka); r->key_b = S(kb);
}

static void fail_report(struct bg_engine *e, const struct bg_verdict *v, const char *ka, uint64_t now)
{
	struct bg_report rep = { .status = 401, .fp = S(v->fp), .key_a = S(ka) };

	bg_report_response(e, &rep, now);
}

static void test_counters(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	uint64_t t = 1000;

	bg_config_defaults(&cfg);
	cfg.window_secs = 60; /* 10 s slots */
	e = bg_engine_new(&cfg);
	CHECK(e != NULL);

	/* 3 requests from the same address: fp_rate = 3, fp_ips = 1 */
	for (int i = 0; i < 3; i++) {
		mkreq(&r, 1, "curl/8", "2.0", "h2", "alice", "");
		bg_check_request(e, &r, &v, t, 0);
	}
	CHECK(strlen(v.fp) == 36 && strlen(v.ja3) == 32);
	CHECK(v.fp_rate == 3 && v.fp_ips == 1 && v.key_a_rate == 3 && v.key_b_rate == 0);
	CHECK(v.fp_fails == 0 && v.key_a_fails == 0 && v.score == 0 && strcmp(v.reason, "-") == 0);

	/* a failure reported by report-response shows up on the next request */
	fail_report(e, &v, "alice", t);
	bg_check_request(e, &r, &v, t, 0);
	CHECK(v.fp_fails == 1 && v.key_a_fails == 1 && v.fp_rate == 4);
	/* a 200 does not count */
	{ struct bg_report ok = { .status = 200, .fp = S(v.fp), .key_a = S("alice") }; bg_report_response(e, &ok, t); }
	bg_check_request(e, &r, &v, t, 0);
	CHECK(v.fp_fails == 1 && v.key_a_fails == 1);

	/* sliding window: 30 s later everything is still there, 60 s later nothing is */
	bg_check_request(e, &r, &v, t + 30, 0);
	CHECK(v.fp_rate == 6 && v.fp_fails == 1);
	bg_check_request(e, &r, &v, t + 30 + 60, 0);
	CHECK(v.fp_rate == 1 && v.fp_fails == 0 && v.key_a_rate == 1 && v.fp_ips == 1);
	/* expiry slot by slot */
	bg_check_request(e, &r, &v, t + 30 + 60 + 50, 0);
	CHECK(v.fp_rate == 2);
	bg_check_request(e, &r, &v, t + 30 + 60 + 60, 0);
	CHECK(v.fp_rate == 2); /* the t+90 request has just left the window, the t+140 one remains */

	/* no fingerprint if the TLS version is missing: key counters still work */
	mkreq(&r, 1, "curl/8", "1.1", "", "bob", "h1");
	r.has_tls_ver = false;
	bg_check_request(e, &r, &v, t + 200, 0);
	CHECK(v.fp[0] == '\0' && v.fp_rate == 0 && v.key_a_rate == 1 && v.key_b_rate == 1);
	bg_engine_free(e);
}

/* The two fingerprints validate their input separately (README, "Memory and
 * hostile input"): bg.fp falls back on the JA3 when the ja4ns cannot be
 * computed, and a JA3 failure does not affect the ja4ns. */
static void test_fp_fallback(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	static char many[257 * 2];

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);

	/* 257 well-formed ciphers: too many for the ja4ns, fine for the JA3 */
	for (unsigned i = 0; i < 257; i++) {
		many[2 * i] = '5';
		many[2 * i + 1] = i == 256 ? '\0' : '-';
	}
	mkreq(&r, 1, "x", "1.1", "", "", "");
	r.ciphers = S(many);
	bg_check_request(e, &r, &v, 10, 0);
	CHECK(strlen(v.ja3) == 32 && strcmp(v.fp, v.ja3) == 0);

	/* malformed groups: no JA3, the ja4ns is unaffected */
	mkreq(&r, 1, "x", "1.1", "", "", "");
	r.groups = S("29-x");
	bg_check_request(e, &r, &v, 10, 0);
	CHECK(v.ja3[0] == '\0' && v.fp[0] == 't');

	/* malformed optional list: same fallback, despite valid ciphers and extensions */
	mkreq(&r, 1, "x", "1.1", "", "", "");
	r.has_sigalgs = true;
	r.sigalgs = S("1027-x");
	bg_check_request(e, &r, &v, 10, 0);
	CHECK(strlen(v.ja3) == 32 && strcmp(v.fp, v.ja3) == 0);

	/* both fail: no fingerprint at all */
	mkreq(&r, 1, "x", "1.1", "", "", "");
	r.ciphers = S("47-x");
	bg_check_request(e, &r, &v, 10, 0);
	CHECK(v.ja3[0] == '\0' && v.fp[0] == '\0');
	bg_engine_free(e);
}

static void test_distinct_ips(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	/* fixed key: the bounds below must not depend on the random hash key */
	bg_engine_set_hash_key(e, (const uint8_t *)"botguard-testkey");
	for (unsigned i = 0; i < 10; i++) {
		mkreq(&r, i, "x", "1.1", "", "", "");
		bg_check_request(e, &r, &v, 500, 0);
	}
	CHECK(v.fp_ips >= 9 && v.fp_ips <= 11);
	for (unsigned i = 10; i < 300; i++) {
		mkreq(&r, i, "x", "1.1", "", "", "");
		bg_check_request(e, &r, &v, 500, 0);
	}
	printf("  300 distinct addresses -> estimate %u\n", v.fp_ips);
	CHECK(v.fp_ips >= 255 && v.fp_ips <= 345); /* +/- 15 % */
	CHECK(v.fp_rate == 300);
	/* the same addresses again: the estimate does not move */
	{
		uint32_t before = v.fp_ips;

		for (unsigned i = 0; i < 300; i++) {
			mkreq(&r, i, "x", "1.1", "", "", "");
			bg_check_request(e, &r, &v, 500, 0);
		}
		CHECK(v.fp_ips == before && v.fp_rate == 600);
	}
	bg_engine_free(e);
}

/* A window that is not a multiple of the number of slots keeps its length. */
static void test_window_length(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	uint64_t t = 1100; /* a multiple of 11: the first event opens a slot */

	bg_config_defaults(&cfg);
	CHECK(bg_config_set(&cfg, "window_secs", "11") == 0);
	e = bg_engine_new(&cfg);
	mkreq(&r, 1, "x", "1.1", "", "alice", "");
	bg_check_request(e, &r, &v, t, 0);
	CHECK(v.key_a_rate == 1);
	bg_check_request(e, &r, &v, t + 10, 0);
	CHECK(v.key_a_rate == 2); /* 10 s later, inside an 11 s window */
	bg_check_request(e, &r, &v, t + 11, 0);
	CHECK(v.key_a_rate == 2); /* the first event has left, the second remains */
	bg_engine_free(e);

	/* same thing after a reload */
	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	bg_config_set(&cfg, "window_secs", "11");
	bg_engine_set_config(e, &cfg);
	bg_check_request(e, &r, &v, t, 0);
	bg_check_request(e, &r, &v, t + 10, 0);
	CHECK(v.key_a_rate == 2);
	bg_engine_free(e);
}

/* The least recently used entry is evicted, even when every access of the set
 * happened within the same second. */
static void test_lru_same_second(void)
{
	const uint8_t *hkey = (const uint8_t *)"botguard-testkey";
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	char keys[5][16];
	unsigned found = 0;
	uint64_t set = 0;

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey);
	/* five key_a values that fall into the same set of the table */
	for (unsigned i = 0; found < 5 && i < 10000000; i++) {
		char k[16];
		uint64_t h;

		snprintf(k, sizeof(k), "k%u", i);
		h = bg_siphash(hkey, k, strlen(k)) & (BG_KEY_SETS - 1);
		if (found == 0)
			set = h;
		if (h == set)
			memcpy(keys[found++], k, sizeof(k));
	}
	CHECK(found == 5);
	for (unsigned i = 0; i < 4; i++) { /* H, A, B, C fill the set */
		mkreq(&r, 1, "x", "1.1", "", keys[i], "");
		bg_check_request(e, &r, &v, 1000, 0);
		CHECK(v.key_a_rate == 1);
	}
	mkreq(&r, 1, "x", "1.1", "", keys[0], "");
	bg_check_request(e, &r, &v, 1000, 0); /* H again: now the most recent */
	CHECK(v.key_a_rate == 2);
	mkreq(&r, 1, "x", "1.1", "", keys[4], "");
	bg_check_request(e, &r, &v, 1000, 0); /* a fifth key evicts one entry */
	mkreq(&r, 1, "x", "1.1", "", keys[0], "");
	bg_check_request(e, &r, &v, 1000, 0);
	CHECK(v.key_a_rate == 3);             /* H was kept */
	mkreq(&r, 1, "x", "1.1", "", keys[1], "");
	bg_check_request(e, &r, &v, 1000, 0);
	CHECK(v.key_a_rate == 1);             /* A, the oldest, was the one evicted */
	bg_engine_free(e);
}

static void test_eviction(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	char key[32];

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	/* 10 times more keys than slots: the table does not grow, it evicts */
	for (unsigned i = 0; i < 10u * BG_KEY_SETS * BG_WAYS; i++) {
		snprintf(key, sizeof(key), "user-%u", i);
		mkreq(&r, 1, "x", "1.1", "", key, key);
		r.has_tls_ver = false;
		bg_check_request(e, &r, &v, 100, 0);
		if (v.key_a_rate != 1) { CHECK(v.key_a_rate == 1); break; }
	}
	CHECK(bg_engine_stats(e)->evict_key_a >= 8u * BG_KEY_SETS * BG_WAYS);
	CHECK(bg_engine_stats(e)->evict_key_b >= 8u * BG_KEY_SETS * BG_WAYS);
	/* a hot key survives a flood of cold keys (LRU) */
	for (unsigned i = 0; i < 200000; i++) {
		mkreq(&r, 1, "x", "1.1", "", "hot", "");
		r.has_tls_ver = false;
		bg_check_request(e, &r, &v, 101 + i / 1000, 0);
		if (i < 199999) {
			snprintf(key, sizeof(key), "cold-%u", i);
			r.key_a = S(key);
			bg_check_request(e, &r, &v, 101 + i / 1000, 0);
		}
	}
	CHECK(v.key_a_rate == 200000);
	/* key longer than BG_MAX_KEY: only the first bytes count, with no overflow */
	{
		static char longkey[4 * BG_MAX_KEY + 1];

		memset(longkey, 'k', sizeof(longkey) - 1);
		mkreq(&r, 1, "x", "1.1", "", longkey, "");
		bg_check_request(e, &r, &v, 400, 0);
		longkey[BG_MAX_KEY + 10] = '\0';
		r.key_a = S(longkey);
		bg_check_request(e, &r, &v, 400, 0);
		CHECK(v.key_a_rate == 2);
	}
	bg_engine_free(e);
}

static void test_score(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	char key[32];
	unsigned first50 = 0, first80 = 0;

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);

	/* spread: 1 request per address, all failing, all with different login names */
	for (unsigned i = 1; i <= 100; i++) {
		snprintf(key, sizeof(key), "victim-%u", i);
		mkreq(&r, i, "python-requests/2.31", "1.1", "http/1.1", key, "");
		bg_check_request(e, &r, &v, 100, 0);
		if (!first50 && v.score >= 50) first50 = i;
		if (!first80 && v.score >= 80) first80 = i;
		fail_report(e, &v, key, 100);
	}
	printf("  spread alone: score>=50 at request %u, >=80 at request %u, final %u (%s)\n",
	       first50, first80, v.score, v.reason);
	CHECK(first50 > cfg.fp_ips_min && first50 < cfg.fp_ips_full);
	CHECK(first80 >= 35 && first80 <= 50); /* ~fp_ips_full, give or take the estimate */
	CHECK(v.score == 80 && strcmp(v.reason, "fp_spread") == 0);
	bg_engine_free(e);

	/* shared fingerprint (same browser): during the attack above, a legitimate
	 * user has the same fingerprint. With no history they are scored like the
	 * attacker; after a success from their address, or with a valid token, the
	 * spread signal no longer applies to them. */
	e = bg_engine_new(&cfg);
	for (unsigned i = 1; i <= 100; i++) {
		snprintf(key, sizeof(key), "victim-%u", i);
		mkreq(&r, i, "x", "2.0", "h2", key, "");
		bg_check_request(e, &r, &v, 100, 0);
		fail_report(e, &v, key, 100);
	}
	mkreq(&r, 5000, "x", "2.0", "h2", "legit", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 80 && v.src_ok == 0);            /* first request: indistinguishable */
	{
		struct bg_report ok = { .status = 200, .src_len = 4, .fp = S(v.fp), .key_a = S("legit") };

		memcpy(ok.src, r.src, 4);
		bg_report_response(e, &ok, 100);
	}
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 0 && v.src_ok == 1 && v.fp_ips > 80); /* address known to succeed */
	mkreq(&r, 7, "x", "2.0", "h2", "victim-x", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 80);                              /* the attacker is still scored */
	bg_config_set(&cfg, "fp_spread_exempt", "0");
	bg_engine_set_config(e, &cfg);
	mkreq(&r, 5000, "x", "2.0", "h2", "legit", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 80);                              /* exemption off: everyone is scored */
	bg_config_set(&cfg, "fp_spread_exempt", "1");
	bg_engine_free(e);

	/* same spread but without failures (widespread browser): zero score */
	e = bg_engine_new(&cfg);
	for (unsigned i = 1; i <= 100; i++) {
		mkreq(&r, i, "Mozilla/5.0 Chrome/120.0", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 100, 0);
	}
	CHECK(v.fp_ips > 80 && v.score == 0);

	/* inconsistency: Chrome UA over HTTP/1.1, or without h2 ALPN */
	mkreq(&r, 1, "Mozilla/5.0 Chrome/120.0 Safari/537.36", "1.1", "http/1.1", "", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == cfg.w_ua_incoherent && strcmp(v.reason, "ua_incoherent") == 0);
	mkreq(&r, 1, "Mozilla/5.0 Firefox/121.0", "2.0", "", "", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == cfg.w_ua_incoherent);
	mkreq(&r, 1, "curl/8.5.0", "1.1", "http/1.1", "", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 0);
	bg_engine_free(e);

	/* failures on the same key_a from a single address */
	e = bg_engine_new(&cfg);
	for (unsigned i = 1; i <= 25; i++) {
		mkreq(&r, 1, "curl/8", "2.0", "h2", "carol", "");
		bg_check_request(e, &r, &v, 100, 0);
		if (i == 5) CHECK(v.score == 0);           /* 4 known failures */
		if (i == 6) CHECK(v.score > 0 && strcmp(v.reason, "key_a_fail") == 0);
		fail_report(e, &v, "carol", 100);
	}
	CHECK(v.score == cfg.w_key_a_fail && v.key_a_fails == 24);
	bg_engine_free(e);

	/* serial actions on the same key_b, rotating addresses, no failures */
	e = bg_engine_new(&cfg);
	first50 = first80 = 0;
	for (unsigned i = 1; i <= 30; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "shop-42");
		bg_check_request(e, &r, &v, 100, 0);
		if (!first50 && v.score >= 50) first50 = i;
		if (!first80 && v.score >= 80) first80 = i;
	}
	printf("  key_b series: score>=50 at request %u, >=80 at request %u\n", first50, first80);
	CHECK(first50 == 14 && first80 == 20 && strcmp(v.reason, "key_b_rate") == 0);
	bg_engine_free(e);

	/* the score is capped at 100 */
	bg_config_set(&cfg, "w_ua_incoherent", "90");
	bg_config_set(&cfg, "w_no_token", "90");
	e = bg_engine_new(&cfg);
	mkreq(&r, 1, "Chrome/1", "1.1", "", "", "");
	bg_check_request(e, &r, &v, 100, 0);
	CHECK(v.score == 100);
	bg_engine_free(e);
}

static void test_token(void)
{
	struct bg_config cfg;
	const char *fp = "ada70206e40642a3e4461f35503241d5";
	char tok[BG_MAX_TOKEN], bad[BG_MAX_TOKEN];
	int n;

	bg_config_defaults(&cfg);
	CHECK(bg_token_mint(&cfg, fp, 2000, "00ff", tok, sizeof(tok)) == -1); /* no secret */
	CHECK(bg_config_set(&cfg, "token_secret", "test-secret") == 0);
	n = bg_token_mint(&cfg, fp, 2000, "0123456789abcdef", tok, sizeof(tok));
	CHECK(n > 0 && (size_t)n == strlen(tok));
	CHECK(bg_token_verify(&cfg, S(tok), fp, 1000));
	CHECK(!bg_token_verify(&cfg, S(tok), fp, 2000));                 /* expired */
	CHECK(!bg_token_verify(&cfg, S(tok), "de350869b8c85de67a350c8d186f11e6", 1000)); /* another client */
	CHECK(!bg_token_verify(&cfg, S(tok), "", 1000));
	CHECK(!bg_token_verify(&cfg, S(""), fp, 1000));
	for (int i = 0; i < n; i++) {                                      /* any tampering is rejected */
		memcpy(bad, tok, (size_t)n + 1);
		bad[i] = bad[i] == '1' ? '2' : '1';
		CHECK(!bg_token_verify(&cfg, S(bad), fp, 1000));
	}
	for (int i = 0; i < n; i++) {                                      /* and so is any truncation */
		struct bg_str t = { tok, (size_t)i };
		CHECK(!bg_token_verify(&cfg, t, fp, 1000));
	}
	bg_config_set(&cfg, "token_secret", "other-secret");
	CHECK(!bg_token_verify(&cfg, S(tok), fp, 1000));
	{
		static char huge[BG_MAX_TOKEN + 50];

		memset(huge, '.', sizeof(huge) - 1);
		CHECK(!bg_token_verify(&cfg, S(huge), fp, 1000));
	}
}

static void test_config(void)
{
	struct bg_config cfg;

	bg_config_defaults(&cfg);
	CHECK(bg_config_set(&cfg, "w_fp_spread", "55") == 0 && cfg.w_fp_spread == 55);
	CHECK(bg_config_set(&cfg, "w_fp_spread", "101") == -1);
	CHECK(bg_config_set(&cfg, "w_fp_spread", "-1") == -1);
	CHECK(bg_config_set(&cfg, "w_fp_spread", "12abc") == -1);
	CHECK(bg_config_set(&cfg, "unknown", "1") == -1);
	CHECK(bg_config_set(&cfg, "window_secs", "0") == -1);
	/* the estimate of addresses saturates near 3200: a limit above it would
	 * never apply; 0 turns the limit off */
	CHECK(bg_config_set(&cfg, "token_ips_max", "3000") == 0 && cfg.token_ips_max == 3000);
	CHECK(bg_config_set(&cfg, "token_ips_max", "3001") == -1);
	CHECK(bg_config_set(&cfg, "token_ips_max", "0") == 0 && cfg.token_ips_max == 0);

	/* a read error is not an empty file: opening a directory succeeds,
	 * reading it fails, and the configuration must be left untouched */
	{
		struct bg_config before;
		char err[256] = "";

		bg_config_set(&cfg, "w_fp_spread", "55");
		before = cfg;
		CHECK(bg_config_load(&cfg, "/", err, sizeof(err)) == -1);
		CHECK(err[0] != '\0');
		CHECK(memcmp(&before, &cfg, sizeof(cfg)) == 0);
	}
}

/* Varints: every value the encoder can produce must decode back. */
static void test_varint(void)
{
	static const uint64_t vals[] = {
		0, 239, 240, 2287, 2288, UINT32_MAX, (1ULL << 53) - 1, 1ULL << 53,
		(1ULL << 60) - 1, 1ULL << 60, (1ULL << 63) - 1, 1ULL << 63,
		UINT64_MAX - 1, UINT64_MAX,
	};
	/* one group too many, and a last group that overflows 64 bits */
	static const unsigned char too_long[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
	static const unsigned char overflow[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
	char buf[16], *p;
	uint64_t v;

	for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
		int n, m;

		p = buf;
		n = encode_varint(vals[i], &p, buf + sizeof(buf));
		CHECK(n > 0 && n <= 10);
		p = buf;
		v = ~vals[i];
		m = decode_varint(&p, buf + n, &v);
		CHECK(m == n && v == vals[i]);
	}
	memcpy(buf, too_long, sizeof(too_long));
	p = buf;
	CHECK(decode_varint(&p, buf + sizeof(too_long), &v) == -1);
	memcpy(buf, overflow, sizeof(overflow));
	p = buf;
	CHECK(decode_varint(&p, buf + sizeof(overflow), &v) == -1);
	/* truncated: the continuation bit announces a byte that is not there */
	p = buf;
	CHECK(decode_varint(&p, buf + 3, &v) == -1);
}

/* Looks up, in an ACK, the string or integer value of variable <name>. */
static bool ack_find(const char *ack, size_t len, const char *name, char *sval, size_t slen, uint64_t *ival)
{
	char *p = (char *)ack + 4 + 5, *end = (char *)ack + len;
	uint64_t x;

	decode_varint(&p, end, &x);
	decode_varint(&p, end, &x);
	while (p < end) {
		char *n;
		uint64_t nl;
		union spoe_data d;
		enum spoe_data_type t;

		p += 3; /* action type, number of arguments, scope */
		if (spoe_decode_buffer(&p, end, &n, &nl) == -1) return false;
		memset(&d, 0, sizeof(d));
		if (spoe_decode_data(&p, end, &d, &t) == -1) return false;
		if (nl == strlen(name) && memcmp(n, name, nl) == 0) {
			if (t == SPOE_DATA_T_STR) {
				snprintf(sval, slen, "%.*s", (int)d.chk.len, d.chk.ptr);
			} else if (t == SPOE_DATA_T_BOOL) {
				*ival = d.boolean;
			} else {
				*ival = d.uint32;
			}
			return true;
		}
	}
	return false;
}

static void test_proto(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_conn_state st;
	struct fb f;
	char out[BG_MAX_REPLY], s[64];
	size_t outlen;
	uint64_t iv = 0;
	uint32_t n;

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	bg_conn_state_init(&st);

	/* a NOTIFY before the HELLO is rejected (DISCONNECT then close) */
	fb_check(&f, 1, "198.51.100.7", "curl/8", "2.0", "h2", "alice", "", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	CHECK(outlen > 4 && (unsigned char)out[4] == SPOE_FRM_T_AGENT_DISCON);

	fb_hello(&f, 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_HELLO && st.hello_done);
	memcpy(&n, out, 4);
	CHECK(ntohl(n) == outlen - 4);

	fb_check(&f, 77, "198.51.100.7", "Mozilla/5.0 Chrome/120", "1.1", "http/1.1", "alice", "", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK && (unsigned char)out[9] == 77);
	CHECK(ack_find(out, outlen, "fp", s, sizeof(s), &iv) && strlen(s) == 36 && s[0] == 't');
	CHECK(ack_find(out, outlen, "ja3", s, sizeof(s), &iv) && strlen(s) == 32);
	CHECK(ack_find(out, outlen, "score", s, sizeof(s), &iv) && iv == cfg.w_ua_incoherent);
	CHECK(ack_find(out, outlen, "fp_ips", s, sizeof(s), &iv) && iv == 1);
	CHECK(ack_find(out, outlen, "key_a_rate", s, sizeof(s), &iv) && iv == 1);
	CHECK(ack_find(out, outlen, "token_ok", s, sizeof(s), &iv) && iv == 0);
	CHECK(ack_find(out, outlen, "reason", s, sizeof(s), &iv) && strcmp(s, "ua_incoherent") == 0);

	/* report-response: empty ACK, and the failure shows on the next request */
	ack_find(out, outlen, "fp", s, sizeof(s), &iv);
	fb_report(&f, 78, 401, "198.51.100.7", s, "alice", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(outlen == 4 + 7);
	/* same ALPN as request 77: the ALPN is part of the counting fingerprint */
	fb_check(&f, 79, "198.51.100.7", "curl/8", "1.1", "http/1.1", "alice", "", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(ack_find(out, outlen, "fp_fails", s, sizeof(s), &iv) && iv == 1);
	CHECK(ack_find(out, outlen, "key_a_fails", s, sizeof(s), &iv) && iv == 1);

	/* frame too short, fragmented frame, second HELLO: DISCONNECT */
	CHECK(bg_proto_handle(e, &st, f.buf, 3, out, sizeof(out), &outlen, 10, 10) == 1);
	f.buf[4] = 0; /* FIN flag cleared */
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	fb_hello(&f, 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	/* announced argument count larger than the content: invalid, with no out-of-frame read */
	fb_check(&f, 80, "198.51.100.7", "curl/8", "2.0", "h2", "alice", "", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f) - 5, out, sizeof(out), &outlen, 10, 10) == 1);

	/* health-check HELLO: reply then close */
	bg_conn_state_init(&st);
	fb_hello(&f, 1);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_HELLO);

	/* DISCONNECT from HAProxy */
	bg_conn_state_init(&st);
	fb_hello(&f, 0);
	bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10);
	fb_init(&f, SPOE_FRM_T_HAPROXY_DISCON, 0, 0);
	fb_name(&f, "status-code"); *f.p++ = SPOE_DATA_T_UINT32; *f.p++ = 0;
	fb_str(&f, "message", "normal");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_DISCON);

	/* supported-versions is a list of "major.minor": major 2 with any minor is
	 * accepted, a mere substring match is not */
	{
		static const struct { const char *list; bool ok; } vs[] = {
			{ "2.0", true }, { "1.0, 2.0", true }, { "2.1", true }, { "2.10,3.0", true },
			{ "12.0", false }, { "1.0", false }, { "2.", false }, { "2.0x", false }, { "", false },
		};

		for (size_t i = 0; i < sizeof(vs) / sizeof(vs[0]); i++) {
			int ret;

			bg_conn_state_init(&st);
			fb_init(&f, SPOE_FRM_T_HAPROXY_HELLO, 0, 0);
			fb_str(&f, "supported-versions", vs[i].list);
			fb_name(&f, "max-frame-size"); *f.p++ = SPOE_DATA_T_UINT32; encode_varint(16380, &f.p, f.end);
			fb_str(&f, "capabilities", "pipelining");
			ret = bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10);
			CHECK(ret == (vs[i].ok ? 0 : 1));
			CHECK((unsigned char)out[4] == (vs[i].ok ? SPOE_FRM_T_AGENT_HELLO : SPOE_FRM_T_AGENT_DISCON));
		}
	}

	/* a UINT32 that does not fit in 32 bits is malformed, not truncated:
	 * 4294967552 must not be taken for a max-frame-size of 256 */
	bg_conn_state_init(&st);
	fb_init(&f, SPOE_FRM_T_HAPROXY_HELLO, 0, 0);
	fb_str(&f, "supported-versions", "2.0");
	fb_name(&f, "max-frame-size"); *f.p++ = SPOE_DATA_T_UINT32; encode_varint(4294967552ULL, &f.p, f.end);
	fb_str(&f, "capabilities", "pipelining");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_DISCON && !st.hello_done);
	/* ... and 4294967697 must not be counted as a 401 */
	{
		uint64_t before = bg_engine_stats(e)->failures_counted, rep_before = bg_engine_stats(e)->reports;

		bg_conn_state_init(&st);
		fb_hello(&f, 0);
		bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10);
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 9, 2);
		fb_msg(&f, "report-response", 3);
		fb_ip4(&f, "src", "198.51.100.7");
		fb_name(&f, "status"); *f.p++ = SPOE_DATA_T_UINT32; encode_varint(4294967697ULL, &f.p, f.end);
		fb_str(&f, "fp", "ada70206e40642a3e4461f35503241d5");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
		CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_DISCON);
		CHECK(bg_engine_stats(e)->failures_counted == before && bg_engine_stats(e)->reports == rep_before);
	}

	/* the negotiated max-frame-size bounds the replies too: with 256 bytes,
	 * one check-request fits in an ACK, two do not */
	bg_conn_state_init(&st);
	fb_init(&f, SPOE_FRM_T_HAPROXY_HELLO, 0, 0);
	fb_str(&f, "supported-versions", "2.0");
	fb_name(&f, "max-frame-size"); *f.p++ = SPOE_DATA_T_UINT32; encode_varint(256, &f.p, f.end);
	fb_str(&f, "capabilities", "pipelining");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(st.max_frame_size == 256);
	fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 7, 1);
	fb_msg(&f, "check-request", 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK && outlen - 4 <= 256);
	/* a request with a fingerprint has a longer verdict: what decides (score,
	 * reason, token, fingerprint) is given first, and the counters only as
	 * far as there is room, rather than no verdict at all */
	{
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 9, 1);
		fb_msg(&f, "check-request", 5);
		fb_int(&f, "tls_ver", 771);
		fb_str(&f, "tls_ciphers", "47");
		fb_str(&f, "tls_exts", "0-43");
		fb_str(&f, "tls_proto", "TLSv1.3");
		fb_str(&f, "alpn", "h2");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK && outlen - 4 <= 256);
		CHECK(ack_find(out, outlen, "score", s, sizeof(s), &iv));
		CHECK(ack_find(out, outlen, "reason", s, sizeof(s), &iv));
		CHECK(ack_find(out, outlen, "token_ok", s, sizeof(s), &iv));
		CHECK(ack_find(out, outlen, "token_worn", s, sizeof(s), &iv));
		CHECK(ack_find(out, outlen, "fp", s, sizeof(s), &iv) && strlen(s) == 36);
		CHECK(ack_find(out, outlen, "ja3", s, sizeof(s), &iv) && strlen(s) == 32);
		CHECK(!ack_find(out, outlen, "key_b_rate", s, sizeof(s), &iv));
	}
	fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 8, 1);
	fb_msg(&f, "check-request", 0);
	fb_msg(&f, "check-request", 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 1);
	CHECK(outlen > 4 && outlen - 4 <= 256);
	CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_DISCON);
	/* header (7 bytes), "status-code" (12), type (1), then the code itself */
	CHECK((unsigned char)out[4 + 7 + 13] == SPOE_FRM_ERR_TOO_BIG);
	bg_engine_free(e);
}

/* Scope byte of the SET-VAR action for variable <name>, -1 if absent. */
static int ack_scope(const char *ack, size_t len, const char *name)
{
	char *p = (char *)ack + 4 + 5, *end = (char *)ack + len;
	uint64_t x;

	decode_varint(&p, end, &x);
	decode_varint(&p, end, &x);
	while (p < end) {
		char *n;
		uint64_t nl;
		union spoe_data d;
		enum spoe_data_type t;
		int scope = (unsigned char)p[2];

		p += 3; /* action type, number of arguments, scope */
		if (spoe_decode_buffer(&p, end, &n, &nl) == -1) return -1;
		memset(&d, 0, sizeof(d));
		if (spoe_decode_data(&p, end, &d, &t) == -1) return -1;
		if (nl == strlen(name) && memcmp(n, name, nl) == 0)
			return scope;
	}
	return -1;
}

/* Stage 0: the "fingerprint" message returns the fingerprints at session
 * scope and touches neither the counters nor the score. */
static void test_fingerprint_msg(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_conn_state st;
	struct fb f;
	char out[BG_MAX_REPLY], fp[64], ja3[64], s[64];
	size_t outlen;
	uint64_t iv = 0;

	bg_config_defaults(&cfg);
	e = bg_engine_new(&cfg);
	bg_conn_state_init(&st);
	fb_hello(&f, 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);

	for (unsigned i = 0; i < 3; i++) {
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 10 + i, 1);
		fb_msg(&f, "fingerprint", 7);
		fb_int(&f, "tls_ver", 771);
		fb_str(&f, "tls_ciphers", T_CIPHERS);
		fb_str(&f, "tls_exts", T_EXTS);
		fb_str(&f, "tls_groups", T_GROUPS);
		fb_str(&f, "tls_ecfmt", "0-1-2");
		fb_str(&f, "tls_proto", "TLSv1.3");
		fb_str(&f, "alpn", "http/1.1");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK);
	}
	CHECK(ack_find(out, outlen, "fp", fp, sizeof(fp), &iv) && strlen(fp) == 36 && fp[0] == 't');
	CHECK(ack_find(out, outlen, "ja3", ja3, sizeof(ja3), &iv) && strlen(ja3) == 32);
	CHECK(ack_scope(out, outlen, "fp") == SPOE_SCOPE_SESS);
	CHECK(ack_scope(out, outlen, "ja3") == SPOE_SCOPE_SESS);
	/* nothing but the two fingerprints */
	CHECK(!ack_find(out, outlen, "score", s, sizeof(s), &iv));
	CHECK(!ack_find(out, outlen, "fp_rate", s, sizeof(s), &iv));
	CHECK(bg_engine_stats(e)->fingerprints == 3 && bg_engine_stats(e)->checks == 0);

	/* same fingerprints as check-request for the same ClientHello, and the
	 * three messages above were not counted: this is the first request */
	fb_check(&f, 20, "198.51.100.7", "curl/8", "1.1", "http/1.1", "", "", "");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(ack_find(out, outlen, "fp", s, sizeof(s), &iv) && strcmp(s, fp) == 0);
	CHECK(ack_find(out, outlen, "ja3", s, sizeof(s), &iv) && strcmp(s, ja3) == 0);
	CHECK(ack_scope(out, outlen, "fp") == SPOE_SCOPE_TXN);
	CHECK(ack_find(out, outlen, "fp_rate", s, sizeof(s), &iv) && iv == 1);

	/* no TLS field: an empty ACK, so that the variables stay unset */
	fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 21, 1);
	fb_msg(&f, "fingerprint", 1);
	fb_str(&f, "alpn", "http/1.1");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(outlen == 4 + 7 && (unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK);
	CHECK(bg_engine_stats(e)->fp_invalid == 1);

	/* ja4ns cannot be computed (malformed optional list), JA3 can: fp falls
	 * back to JA3, as it does for check-request */
	fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 22, 1);
	fb_msg(&f, "fingerprint", 6);
	fb_int(&f, "tls_ver", 771);
	fb_str(&f, "tls_ciphers", T_CIPHERS);
	fb_str(&f, "tls_exts", T_EXTS);
	fb_str(&f, "tls_groups", T_GROUPS);
	fb_str(&f, "tls_ecfmt", "0-1-2");
	fb_str(&f, "tls_sigalgs", "1027-x");
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
	CHECK(ack_find(out, outlen, "fp", fp, sizeof(fp), &iv) && strlen(fp) == 32);
	CHECK(ack_find(out, outlen, "ja3", ja3, sizeof(ja3), &iv) && strcmp(fp, ja3) == 0);
	bg_engine_free(e);
}

/* Replays <text> and returns the result; the report itself is not checked
 * here (see tests/replay/expected.txt). */
static int replay_text(const struct bg_config *cfg, const char *text, unsigned t0, unsigned t1,
                       struct bg_replay_result *r)
{
	struct bg_replay_opts o = { .thresholds = { t0, t1 }, .nthresholds = t1 ? 2 : 1, .top = 3 };
	/* An empty input is an empty file: fmemopen() refuses a size of zero
	 * under the address sanitizer of some compilers (gcc 11), and the replay
	 * would then not be reached at all. */
	FILE *in = *text ? fmemopen((void *)text, strlen(text), "r") : fopen("/dev/null", "r");
	int ret;

	if (!in)
		return -2;
	ret = bg_replay(cfg, in, NULL, &o, r);
	fclose(in);
	return ret;
}

static void test_replay(void)
{
	struct bg_config cfg;
	struct bg_replay_result r;
	static char buf[128 * 1024];
	size_t n;

	bg_config_defaults(&cfg);
	cfg.window_secs = 300;

	/* --- parsing: comments, quotes, unknown fields, lines that are not events --- */
	CHECK(replay_text(&cfg,
	      "# a comment\n"
	      "\n"
	      "   \t\n"
	      "ts=100 src=192.0.2.1 fp=abc status=200 key_a=alice ua=\"a \\\"quoted\\\" \\\\ agent\" extra=1\n"
	      "status=401 ts=101.5 key_a=\"alice\" fp=abc src=2001:db8::1\r\n"
	      "ts=102\n"
	      "src=192.0.2.1 status=200\n"            /* no ts */
	      "ts=abc src=192.0.2.1\n"                /* bad ts */
	      "ts=103 src=999.1.1.1\n"                /* bad address */
	      "ts=104 status=20x\n"                   /* bad status */
	      "ts=105 ua=\"never closed\n"            /* bad quote */
	      "ts=106 ua=\"closed\"glued\n"           /* text after a quote */
	      "ts=107 fp=0123456789012345678901234567890123456789x\n" /* fp too long */
	      "ts=-1\n"
	      "ts=nan\n"
	      "garbage\n"
	      "ts=108 status= src= fp=\n",            /* empty values: absent */
	      50, 0, &r) == 0);
	CHECK(r.events == 4 && r.skipped == 10 && r.out_of_order == 0);
	CHECK(r.successes == 1 && r.failures == 1);
	CHECK(r.first_ts == 100 && r.last_ts == 108);
	CHECK(r.nlevels == 1 && r.lv[0].threshold == 50 && r.lv[0].hits == 0);

	/* nothing usable, an empty file: no event, no error */
	CHECK(replay_text(&cfg, "", 50, 0, &r) == 0 && r.events == 0 && r.skipped == 0);
	/* invalid options */
	{
		struct bg_replay_opts o = { .nthresholds = 0 };
		FILE *in = fmemopen((void *)"ts=1\n", 5, "r");

		CHECK(bg_replay(&cfg, in, NULL, &o, &r) == -1);
		o.nthresholds = BG_REPLAY_MAX_THRESHOLDS + 1;
		CHECK(bg_replay(&cfg, in, NULL, &o, &r) == -1);
		fclose(in);
	}

	/* --- key_a failures: the same sequence as bg_check_request() by hand ---
	 * 25 refused attempts on one account, one per second: the signal starts
	 * at key_a_fail_min failures already counted and is full at key_a_fail_full. */
	n = 0;
	for (unsigned i = 0; i < 25; i++)
		n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=%u src=192.0.2.7 fp=fp1 status=401 key_a=alice\n", 1000 + i);
	CHECK(replay_text(&cfg, buf, 1, cfg.w_key_a_fail, &r) == 0);
	CHECK(r.events == 25 && r.failures == 25);
	CHECK(r.lv[0].hits == 25 - cfg.key_a_fail_min);   /* any point at all */
	CHECK(r.lv[1].hits == 25 - cfg.key_a_fail_full);  /* all the points */
	CHECK(r.lv[0].first_ts == 1000 + cfg.key_a_fail_min);
	CHECK(r.lv[0].n_src == 1 && r.lv[0].n_key_a == 1 && r.lv[0].n_fp == 1 && r.lv[0].n_key_b == 0);
	CHECK(r.lv[0].by_reason[4] == r.lv[0].hits);      /* key_a_fail */
	CHECK(r.lv[0].hits_ok == 0 && r.lv[0].src_ok == 0 && r.lv[0].key_a_ok == 0);

	/* --- the clock is the clock of the events ---
	 * the same 25 attempts, one every 10 minutes: each one falls out of the
	 * 5-minute window before the next, nothing ever accumulates. */
	n = 0;
	for (unsigned i = 0; i < 25; i++)
		n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=%u src=192.0.2.7 fp=fp1 status=401 key_a=alice\n", 1000 + 600 * i);
	CHECK(replay_text(&cfg, buf, 1, 0, &r) == 0);
	CHECK(r.events == 25 && r.lv[0].hits == 0);
	CHECK(r.last_ts - r.first_ts == 24 * 600);

	/* --- an event older than the previous one does not move the clock back --- */
	CHECK(replay_text(&cfg, "ts=500 status=200\nts=499.2 status=200\nts=501 status=200\n", 50, 0, &r) == 0);
	CHECK(r.events == 3 && r.out_of_order == 1 && r.first_ts == 500 && r.last_ts == 501);

	/* --- false positive candidates ---
	 * a failing account is caught, then succeeds: the success is a caught
	 * request that succeeded, and its address and key are candidates. */
	n = 0;
	for (unsigned i = 0; i < 25; i++)
		n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=%u src=192.0.2.7 fp=fp1 status=401 key_a=alice\n", 2000 + i);
	n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=2025 src=192.0.2.7 fp=fp1 status=200 key_a=alice\n");
	/* an unrelated client that succeeds and is never caught */
	n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=2026 src=192.0.2.8 fp=fp2 status=200 key_a=bob\n");
	CHECK(replay_text(&cfg, buf, 1, 0, &r) == 0);
	CHECK(r.events == 27 && r.successes == 2);
	CHECK(r.lv[0].hits == 25 - cfg.key_a_fail_min + 1 && r.lv[0].hits_ok == 1);
	CHECK(r.lv[0].n_src == 1 && r.lv[0].src_ok == 1);
	CHECK(r.lv[0].n_key_a == 1 && r.lv[0].key_a_ok == 1);

	/* --- spread: one fingerprint, many addresses, all refused; the logged
	 * fingerprint is used as it is, no TLS field is needed --- */
	n = 0;
	for (unsigned i = 0; i < 60; i++)
		n += (size_t)snprintf(buf + n, sizeof(buf) - n,
		                      "ts=%u src=203.0.113.%u fp=t13i3012h1_1d37bd780c83_900dfd039035 status=401 key_a=v%u\n",
		                      3000 + i, 1 + i, i);
	CHECK(replay_text(&cfg, buf, cfg.w_fp_spread, 0, &r) == 0);
	CHECK(r.lv[0].hits > 0 && r.lv[0].hits < 60 && r.lv[0].n_fp == 1);
	CHECK(r.lv[0].by_reason[0] == r.lv[0].hits);      /* fp_spread */
	CHECK(r.lv[0].n_src == r.lv[0].hits && r.lv[0].n_key_a == r.lv[0].hits);

	/* --- a token is checked against the time of its own event ---
	 * the token expires at ts=5010; the event that carries it is dated 5005
	 * but is read after an event dated 5020. Without a valid token the
	 * request gets w_no_token points; with it, none. */
	{
		struct bg_config tc = cfg;
		char tok[BG_MAX_TOKEN];

		bg_config_set(&tc, "token_secret", "replay-test");
		tc.w_no_token = 60;
		CHECK(bg_token_mint(&tc, "fp1", 5010, "00ff", tok, sizeof(tok)) > 0);
		snprintf(buf, sizeof(buf), "ts=5020 fp=fp1\nts=5005 fp=fp1 token=%s\nts=5021 fp=fp1 token=%s\n", tok, tok);
		CHECK(replay_text(&tc, buf, 60, 0, &r) == 0);
		CHECK(r.events == 3 && r.out_of_order == 1);
		/* no token, valid at its own time, expired at its own time */
		CHECK(r.lv[0].hits == 2);
	}

	/* --- values that come from clients are made safe to display --- */
	{
		struct bg_replay_opts o = { .thresholds = { 1 }, .nthresholds = 1, .top = 3, .verbose = true };
		char *rep = NULL;
		size_t replen = 0;
		FILE *in, *out = open_memstream(&rep, &replen);

		n = 0;
		for (unsigned i = 0; i < 25; i++)
			n += (size_t)snprintf(buf + n, sizeof(buf) - n,
			                      "ts=%u src=192.0.2.7 fp=\"f\x1b[2Jp\" status=401 key_a=\"al\x1b[31mice\x7f\"\n", 6000 + i);
		in = fmemopen(buf, n, "r");
		CHECK(in && out && bg_replay(&cfg, in, out, &o, &r) == 0);
		fclose(in);
		fclose(out);
		CHECK(rep && r.lv[0].hits > 0);
		CHECK(rep && strchr(rep, '\x1b') == NULL && strchr(rep, '\x7f') == NULL);
		CHECK(rep && strstr(rep, "al\\x1b[31mice\\x7f") != NULL);
		CHECK(rep && strstr(rep, "fp=f\\x1b[2Jp ") != NULL);   /* the per-event line too */
		free(rep);
	}

	/* --- many distinct keys: the maps grow --- */
	n = 0;
	for (unsigned i = 0; i < 1500; i++)
		n += (size_t)snprintf(buf + n, sizeof(buf) - n, "ts=%u src=198.51.%u.%u key_a=k%u key_b=k%u\n",
		                      4000 + i, i / 250, 1 + i % 250, i, i % 7);
	CHECK(n < sizeof(buf));
	CHECK(replay_text(&cfg, buf, 1, 0, &r) == 0 && r.events == 1500);
	CHECK(r.lv[0].n_key_b == 7 && r.lv[0].by_reason[5] == r.lv[0].hits && r.lv[0].hits > 0);
}

/* Stage 2: a token that is not expected everywhere, and an outcome announced
 * by the application instead of being guessed from the status. */
static unsigned frame_score(struct bg_engine *e, struct bg_conn_state *st, struct fb *f)
{
	char out[BG_MAX_REPLY], s[64];
	size_t outlen;
	uint64_t iv = 999;

	if (bg_proto_handle(e, st, f->buf, fb_len(f), out, sizeof(out), &outlen, 10, 10) != 0 ||
	    !ack_find(out, outlen, "score", s, sizeof(s), &iv))
		return 999;
	return (unsigned)iv;
}

static void test_stage2(void)
{
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	struct bg_conn_state st;
	struct fb f;
	char tok[BG_MAX_TOKEN], out[BG_MAX_REPLY];
	size_t outlen;
	const struct bg_stats *s;

	bg_config_defaults(&cfg);
	cfg.w_no_token = 30;
	CHECK(bg_config_set(&cfg, "token_secret", "test-secret") == 0);
	e = bg_engine_new(&cfg);
	s = bg_engine_stats(e);

	/* --- token expected or not --- */
	mkreq(&r, 1, "curl/8", "2.0", "h2", "", "");
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.score == 30 && strcmp(v.reason, "no_token") == 0 && !v.token_ok);
	r.token_optional = true;
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.score == 0 && strcmp(v.reason, "-") == 0 && !v.token_ok);
	CHECK(s->token_absent == 2 && s->token_invalid == 0 && s->token_valid == 0);
	/* a token that is not valid is still reported as such */
	r.token = S("v1.junk");
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.score == 0 && !v.token_ok && s->token_invalid == 1);
	r.token_optional = false;
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.score == 30 && s->token_invalid == 2);
	CHECK(bg_token_mint(&cfg, v.fp, 2000, "0123456789abcdef", tok, sizeof(tok)) > 0);
	r.token = S(tok);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.score == 0 && v.token_ok && s->token_valid == 1 && s->token_absent == 2);

	/* --- outcome --- */
	{
		struct bg_report rep = { .status = 302, .src = { 198, 51, 0, 1 }, .src_len = 4,
		                         .fp = S(v.fp), .key_a = S("alice") };

		CHECK(bg_report_outcome(&rep) == 1);
		rep.status = 401; CHECK(bg_report_outcome(&rep) == -1);
		rep.status = 403; CHECK(bg_report_outcome(&rep) == -1);
		rep.status = 500; CHECK(bg_report_outcome(&rep) == 0);
		rep.status = 0;   CHECK(bg_report_outcome(&rep) == 0);
		rep.status = 302; rep.outcome = S("failed"); CHECK(bg_report_outcome(&rep) == -1);
		rep.status = 401; rep.outcome = S("ok");     CHECK(bg_report_outcome(&rep) == 1);
		rep.status = 200; rep.outcome = S("code");   CHECK(bg_report_outcome(&rep) == 0);
		rep.status = 401; rep.outcome = S("code");   CHECK(bg_report_outcome(&rep) == 0);
		rep.status = 401; rep.outcome = S("OK");     CHECK(bg_report_outcome(&rep) == 0);
		rep.status = 401; rep.outcome = S("failedx"); CHECK(bg_report_outcome(&rep) == 0);

		/* the same redirect whether the password is right or wrong: only the
		 * outcome tells */
		mkreq(&r, 1, "curl/8", "2.0", "h2", "alice", "");
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.fp_fails == 0 && v.key_a_fails == 0 && v.src_ok == 0);
		rep.status = 302; rep.outcome = S("failed");
		bg_report_response(e, &rep, 10);
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.fp_fails == 1 && v.key_a_fails == 1 && v.src_ok == 0);
		rep.outcome = S("code");                 /* an intermediate step: neither */
		bg_report_response(e, &rep, 10);
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.fp_fails == 1 && v.key_a_fails == 1 && v.src_ok == 0);
		rep.status = 401; rep.outcome = S("ok"); /* the outcome wins over the status */
		bg_report_response(e, &rep, 10);
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.fp_fails == 1 && v.key_a_fails == 1 && v.src_ok == 1);
		CHECK(s->failures_counted == 1);
	}
	bg_engine_free(e);

	/* --- the same, through frames --- */
	e = bg_engine_new(&cfg);
	s = bg_engine_stats(e);
	bg_conn_state_init(&st);
	fb_hello(&f, 0);
	CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);

#define TOKEN_REQUIRED_FRAME(sid, arg) do { \
	fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, (sid), 1); \
	fb_msg(&f, "check-request", 2); \
	fb_ip4(&f, "src", "198.51.100.7"); \
	arg; \
} while (0)
	TOKEN_REQUIRED_FRAME(1, fb_bool(&f, "token_required", 1));
	CHECK(frame_score(e, &st, &f) == 30);
	TOKEN_REQUIRED_FRAME(2, fb_bool(&f, "token_required", 0));
	CHECK(frame_score(e, &st, &f) == 0);
	TOKEN_REQUIRED_FRAME(3, fb_int(&f, "token_required", 0));
	CHECK(frame_score(e, &st, &f) == 0);
	TOKEN_REQUIRED_FRAME(4, fb_int(&f, "token_required", 1));
	CHECK(frame_score(e, &st, &f) == 30);
	/* a string is not a boolean: the token stays expected */
	TOKEN_REQUIRED_FRAME(5, fb_str(&f, "token_required", "0"));
	CHECK(frame_score(e, &st, &f) == 30);
	TOKEN_REQUIRED_FRAME(6, fb_str(&f, "ua", "curl/8"));       /* absent: expected */
	CHECK(frame_score(e, &st, &f) == 30);
#undef TOKEN_REQUIRED_FRAME
	CHECK(s->token_absent == 6);

	fb_check(&f, 7, "198.51.100.7", "curl/8", "2.0", "h2", "alice", "", "");
	CHECK(frame_score(e, &st, &f) == 30);
	{
		char fp[64], sv[64];
		uint64_t iv = 0;

		bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10);
		CHECK(ack_find(out, outlen, "fp", fp, sizeof(fp), &iv));
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 8, 2);
		fb_msg(&f, "report-response", 5);
		fb_ip4(&f, "src", "198.51.100.7");
		fb_int(&f, "status", 302);
		fb_str(&f, "fp", fp);
		fb_str(&f, "key_a", "alice");
		fb_str(&f, "outcome", "failed");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		fb_check(&f, 9, "198.51.100.7", "curl/8", "2.0", "h2", "alice", "", "");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK(ack_find(out, outlen, "key_a_fails", sv, sizeof(sv), &iv) && iv == 1);
		CHECK(ack_find(out, outlen, "src_ok", sv, sizeof(sv), &iv) && iv == 0);
		/* an outcome that is not a string is ignored: the status decides */
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 10, 2);
		fb_msg(&f, "report-response", 5);
		fb_ip4(&f, "src", "198.51.100.7");
		fb_int(&f, "status", 200);
		fb_str(&f, "fp", fp);
		fb_str(&f, "key_a", "alice");
		fb_int(&f, "outcome", 1);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		fb_check(&f, 11, "198.51.100.7", "curl/8", "2.0", "h2", "alice", "", "");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK(ack_find(out, outlen, "key_a_fails", sv, sizeof(sv), &iv) && iv == 1);
		CHECK(ack_find(out, outlen, "src_ok", sv, sizeof(sv), &iv) && iv == 1);
	}
	/* report-denied: neither a failure nor a success, whatever is sent with it */
	{
		char fp[64], sv[64];
		uint64_t iv = 0;
		uint64_t before = s->denied;

		fb_check(&f, 20, "198.51.100.9", "curl/8", "2.0", "h2", "bob", "", "");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK(ack_find(out, outlen, "fp", fp, sizeof(fp), &iv));
		CHECK(ack_find(out, outlen, "key_a_fails", sv, sizeof(sv), &iv) && iv == 0);
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 21, 2);
		fb_msg(&f, "report-denied", 5);
		fb_ip4(&f, "src", "198.51.100.9");
		fb_int(&f, "status", 200);
		fb_str(&f, "fp", fp);
		fb_str(&f, "key_a", "bob");
		fb_str(&f, "outcome", "ok");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK(outlen == 4 + 7 && s->denied == before + 1);
		fb_check(&f, 22, "198.51.100.9", "curl/8", "2.0", "h2", "bob", "", "");
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 10) == 0);
		CHECK(ack_find(out, outlen, "key_a_fails", sv, sizeof(sv), &iv) && iv == 0);
		CHECK(ack_find(out, outlen, "src_ok", sv, sizeof(sv), &iv) && iv == 0);
		CHECK(ack_find(out, outlen, "fp_denied", sv, sizeof(sv), &iv) && iv == 1);
	}
	bg_engine_free(e);

	/* --- refusals and the spread signal --- */
	{
		struct bg_report den = { .denied = true };
		struct bg_config plain;
		unsigned i;

		bg_config_defaults(&plain);
		e = bg_engine_new(&plain);
		s = bg_engine_stats(e);
		/* an attack: 60 addresses, every answer a failure */
		for (i = 1; i <= 60; i++) {
			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10, 1000);
			fail_report(e, &v, "", 10);
		}
		CHECK(v.score == 80 && strcmp(v.reason, "fp_spread") == 0);
		den.fp = S(v.fp);
		/* refused from then on, 500 times: the signal holds, where 500
		 * unreported requests would have diluted the failures below 50 % */
		for (i = 61; i <= 560; i++) {
			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10, 1000);
			CHECK(v.score == 80);
			bg_report_response(e, &den, 10);
		}
		CHECK(v.fp_denied == 499 && v.fp_fails == 60 && s->denied == 500 && s->failures_counted == 60);
		/* the refusals are not failures either: once the attack has stopped
		 * and a share of the requests is let through and succeeds, the
		 * signal goes away, however many refusals there were */
		for (i = 600; i <= 700; i++) {
			struct bg_report ok = { .status = 200, .fp = den.fp };

			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10, 1000);
			bg_report_response(e, &ok, 10);
		}
		CHECK(v.score == 0 && v.fp_fails == 60);
		bg_engine_free(e);

		/* everything refused and nothing answered any more: the signal
		 * lasts as long as the answered failures stay in the window */
		e = bg_engine_new(&plain);
		for (i = 1; i <= 60; i++) {
			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10, 1000);
			fail_report(e, &v, "", 10);
		}
		for (i = 61; i <= 100; i++) {
			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10 + plain.window_secs / 2, 1000);
			CHECK(v.score == 80);
			bg_report_response(e, &den, 10 + plain.window_secs / 2);
		}
		mkreq(&r, 101, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 10 + plain.window_secs + plain.window_secs / 6 + 1, 1000);
		CHECK(v.fp_fails == 0 && v.fp_denied == 40 && v.score == 0);
		bg_engine_free(e);

		/* an application that answers "denied" has answered: that is an
		 * outcome like any other that settles nothing, not a refusal */
		e = bg_engine_new(&plain);
		s = bg_engine_stats(e);
		for (i = 1; i <= 10; i++) {
			struct bg_report app = { .status = 200, .outcome = S("denied") };

			mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
			bg_check_request(e, &r, &v, 10, 1000);
			app.fp = S(v.fp);
			bg_report_response(e, &app, 10);
		}
		mkreq(&r, 11, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.fp_denied == 0 && v.fp_rate == 11 && s->denied == 0 && s->failures_counted == 0);
		bg_engine_free(e);

		/* a refusal reported just after the slot has turned is counted with
		 * its request, in the slot before, and expires with it */
		e = bg_engine_new(&plain);
		mkreq(&r, 1, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, plain.window_secs / 6 - 1, 1000);
		den.fp = S(v.fp);
		bg_report_response(e, &den, plain.window_secs / 6);
		mkreq(&r, 2, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, plain.window_secs / 6, 1000);
		CHECK(v.fp_rate == 2 && v.fp_denied == 1);
		bg_check_request(e, &r, &v, plain.window_secs, 1000);
		CHECK(v.fp_rate == 2 && v.fp_denied == 0);
		/* and in its own slot otherwise */
		bg_report_response(e, &den, plain.window_secs);
		bg_check_request(e, &r, &v, plain.window_secs + plain.window_secs / 6, 1000);
		CHECK(v.fp_rate == 2 && v.fp_denied == 1);
		/* a denied report for an unknown fingerprint creates nothing */
		den.fp = S("unknown-fingerprint");
		bg_report_response(e, &den, 10);
		den.fp = S("");
		bg_report_response(e, &den, 10);
		bg_engine_free(e);
	}

	/* --- and in a replay --- */
	{
		struct bg_replay_result rr;

		CHECK(replay_text(&cfg,
		      "ts=100 src=192.0.2.1 fp=abc key_a=alice status=302 outcome=failed\n"
		      "ts=101 src=192.0.2.1 fp=abc key_a=alice status=302 outcome=code token_required=0\n"
		      "ts=102 src=192.0.2.1 fp=abc key_a=alice outcome=ok token=v1.junk\n"
		      "ts=103 src=192.0.2.1 fp=abc key_a=alice status=302 outcome=\n"
		      "ts=104 src=192.0.2.1 fp=abc token_required=2\n", 30, 0, &rr) == 0);
		CHECK(rr.events == 4 && rr.skipped == 1);
		CHECK(rr.failures == 1 && rr.successes == 2);
		CHECK(rr.token_absent == 3 && rr.token_invalid == 1 && rr.token_valid == 0);
		CHECK(rr.lv[0].hits == 3);     /* every event but the one that expects no token */
	}
}

/* Stage 4: a token issued against a proof of work, with nothing stored. */
#include <openssl/evp.h>

/* Brute-force answer to a challenge of <bits> bits; false if none below 2^24. */
static bool solve(const char *challenge, unsigned bits, char sol[BG_MAX_SOLUTION + 1])
{
	char work[BG_MAX_CHALLENGE + 2 + BG_MAX_SOLUTION];
	unsigned char d[EVP_MAX_MD_SIZE];
	unsigned int dl;

	for (unsigned n = 0; n < (1u << 24); n++) {
		int len = snprintf(work, sizeof(work), "%s.%u", challenge, n);
		unsigned i;

		EVP_Digest(work, (size_t)len, d, &dl, EVP_sha256(), NULL);
		for (i = 0; i < bits; i++)
			if (d[i / 8] & (0x80u >> (i % 8)))
				break;
		if (i == bits) {
			snprintf(sol, BG_MAX_SOLUTION + 1, "%u", n);
			return true;
		}
	}
	return false;
}

/* A solution that does not answer the challenge. */
static bool unsolve(const char *challenge, unsigned bits, char sol[BG_MAX_SOLUTION + 1])
{
	char work[BG_MAX_CHALLENGE + 2 + BG_MAX_SOLUTION];
	unsigned char d[EVP_MAX_MD_SIZE];
	unsigned int dl;

	for (unsigned n = 0; n < 1000; n++) {
		int len = snprintf(work, sizeof(work), "%s.%u", challenge, n);

		EVP_Digest(work, (size_t)len, d, &dl, EVP_sha256(), NULL);
		for (unsigned i = 0; i < bits; i++)
			if (d[i / 8] & (0x80u >> (i % 8))) {
				snprintf(sol, BG_MAX_SOLUTION + 1, "%u", n);
				return true;
			}
	}
	return false;
}

static void fb_tls_msg(struct fb *f, uint64_t sid, const char *msg, const char *alpn, unsigned extra)
{
	fb_init(f, SPOE_FRM_T_HAPROXY_NOTIFY, sid, 1);
	fb_msg(f, msg, 7 + extra);
	fb_int(f, "tls_ver", 771);
	fb_str(f, "tls_ciphers", T_CIPHERS);
	fb_str(f, "tls_exts", T_EXTS);
	fb_str(f, "tls_groups", T_GROUPS);
	fb_str(f, "tls_ecfmt", "0-1-2");
	fb_str(f, "tls_proto", "TLSv1.3");
	fb_str(f, "alpn", alpn);
}

static void test_challenge(void)
{
	static const unsigned char nonce[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
	const char *fp = "t13d1516h2_8daaf6152771_02713d6af862", *other = "t13i301100_1d37bd780c83_3142aac3dc2f";
	struct bg_config cfg;
	char ch[BG_MAX_CHALLENGE + 1], bad[BG_MAX_CHALLENGE + 1], sol[BG_MAX_SOLUTION + 1], nosol[BG_MAX_SOLUTION + 1];
	char tok[BG_MAX_TOKEN + 1], tok2[BG_MAX_TOKEN + 1];
	const char *why;
	int n;

	bg_config_defaults(&cfg);
	CHECK(cfg.pow_bits == 14 && cfg.challenge_ttl == 120 && cfg.token_ttl == 7 * 86400);
	CHECK(bg_config_set(&cfg, "pow_bits", "33") == -1 && bg_config_set(&cfg, "challenge_ttl", "5") == -1);
	CHECK(bg_config_set(&cfg, "token_ttl", "3600") == 0 && cfg.token_ttl == 3600);
	CHECK(bg_config_set(&cfg, "pow_bits", "10") == 0);

	/* no secret: no challenge, no token */
	CHECK(bg_challenge_make(&cfg, fp, 1000, cfg.pow_bits, nonce, ch, sizeof(ch)) == -1);
	CHECK(bg_config_set(&cfg, "token_secret", "test-secret") == 0);
	CHECK(bg_challenge_make(&cfg, "", 1000, cfg.pow_bits, nonce, ch, sizeof(ch)) == -1);
	CHECK(bg_challenge_make(&cfg, fp, 1000, cfg.pow_bits, nonce, ch, 50) == -1);
	n = bg_challenge_make(&cfg, fp, 1000, cfg.pow_bits, nonce, ch, sizeof(ch));
	CHECK(n > 0 && (size_t)n == strlen(ch) && (size_t)n <= BG_MAX_CHALLENGE);
	CHECK(strncmp(ch, "c1.1120.0123456789abcdef.10.", 28) == 0);
	CHECK(solve(ch, 10, sol) && unsolve(ch, 10, nosol));

	/* the work done: a token, valid for this client and for token_ttl */
	why = bg_challenge_redeem(&cfg, S(ch), S(sol), fp, 1010, tok, sizeof(tok));
	CHECK(why == NULL);
	CHECK(strncmp(tok, "v1.4610.0123456789abcdef.", 25) == 0);
	CHECK(bg_token_verify(&cfg, S(tok), fp, 4609) && !bg_token_verify(&cfg, S(tok), fp, 4610));
	CHECK(!bg_token_verify(&cfg, S(tok), other, 1010));
	/* replayed: the same token, not another identity */
	CHECK(bg_challenge_redeem(&cfg, S(ch), S(sol), fp, 1010, tok2, sizeof(tok2)) == NULL &&
	      strcmp(tok, tok2) == 0);

#define REFUSED(c, s, f, now, reason) do { \
	why = bg_challenge_redeem(&cfg, (c), (s), (f), (now), tok2, sizeof(tok2)); \
	CHECK(why != NULL && strcmp(why, (reason)) == 0); \
} while (0)
	REFUSED(S(ch), S(nosol), fp, 1010, "bad_solution");
	REFUSED(S(ch), S(""), fp, 1010, "bad_solution");
	REFUSED(S(ch), S("123456789012345678901"), fp, 1010, "bad_solution");
	REFUSED(S(ch), S("12 4"), fp, 1010, "bad_solution");
	REFUSED(S(ch), S("AB"), fp, 1010, "bad_solution");
	REFUSED(S(ch), S(sol), fp, 1120, "expired");
	REFUSED(S(ch), S(sol), other, 1010, "other_client");
	REFUSED(S(ch), S(sol), "", 1010, "no_fingerprint");
	REFUSED(S(""), S(sol), fp, 1010, "bad_challenge");
	REFUSED(S(tok), S(sol), fp, 1010, "bad_challenge");     /* a token is not a challenge */
	CHECK(!bg_token_verify(&cfg, S(ch), fp, 1010));           /* nor a challenge a token */
	for (int i = 0; i < n; i++) {                             /* any tampering is refused */
		memcpy(bad, ch, (size_t)n + 1);
		bad[i] = bad[i] == '1' ? '2' : '1';
		CHECK(bg_challenge_redeem(&cfg, S(bad), S(sol), fp, 1010, tok2, sizeof(tok2)) != NULL);
	}
	for (int i = 0; i < n; i++) {                             /* and so is any truncation */
		struct bg_str t = { ch, (size_t)i };
		CHECK(bg_challenge_redeem(&cfg, t, S(sol), fp, 1010, tok2, sizeof(tok2)) != NULL);
	}
	{
		static char huge[BG_MAX_CHALLENGE + 50];

		memset(huge, '.', sizeof(huge) - 1);
		REFUSED(S(huge), S(sol), fp, 1010, "bad_challenge");
	}
	/* the difficulty is the one signed in the challenge, not the current one */
	cfg.pow_bits = 0;
	CHECK(bg_challenge_redeem(&cfg, S(ch), S(nosol), fp, 1010, tok2, sizeof(tok2)) != NULL);
	n = bg_challenge_make(&cfg, fp, 1000, cfg.pow_bits, nonce, bad, sizeof(bad));
	CHECK(n > 0 && bg_challenge_redeem(&cfg, S(bad), S("0"), fp, 1010, tok2, sizeof(tok2)) == NULL);
	cfg.pow_bits = 10;
	bg_config_set(&cfg, "token_secret", "other-secret");
	REFUSED(S(ch), S(sol), fp, 1010, "bad_challenge");
	cfg.token_secret_len = 0;
	REFUSED(S(ch), S(sol), fp, 1010, "no_secret");
#undef REFUSED

	/* --- through frames: challenge, token, then a scored request --- */
	{
		struct bg_engine *e;
		struct bg_conn_state st;
		struct fb f;
		char out[BG_MAX_REPLY], c1[BG_MAX_CHALLENGE + 1], c2[BG_MAX_CHALLENGE + 1], sv[BG_MAX_TOKEN + 1];
		size_t outlen;
		uint64_t iv = 0;
		const struct bg_stats *stt;

		bg_config_defaults(&cfg);
		cfg.pow_bits = 8;
		cfg.w_no_token = 30;
		bg_config_set(&cfg, "token_secret", "test-secret");
		e = bg_engine_new(&cfg);
		stt = bg_engine_stats(e);
		bg_conn_state_init(&st);
		fb_hello(&f, 0);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);

		fb_tls_msg(&f, 1, "get-challenge", "h2", 0);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "challenge", c1, sizeof(c1), &iv) && strncmp(c1, "c1.1120.", 8) == 0);
		CHECK(ack_scope(out, outlen, "challenge") == SPOE_SCOPE_TXN);
		CHECK(ack_find(out, outlen, "pow_bits", sv, sizeof(sv), &iv) && iv == 8);
		CHECK(!ack_find(out, outlen, "score", sv, sizeof(sv), &iv));
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "challenge", c2, sizeof(c2), &iv) && strcmp(c1, c2) != 0); /* random nonce */
		CHECK(stt->challenges == 2 && stt->checks == 0);

		/* no TLS field: nothing to bind a challenge to, nothing is set */
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, 2, 1);
		fb_msg(&f, "get-challenge", 0);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK((unsigned char)out[4] == SPOE_FRM_T_AGENT_ACK && !ack_find(out, outlen, "challenge", sv, sizeof(sv), &iv));

		CHECK(solve(c1, 8, sol) && unsolve(c1, 8, nosol));
		fb_tls_msg(&f, 3, "issue-token", "h2", 2);
		fb_str(&f, "challenge", c1);
		fb_str(&f, "solution", nosol);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(!ack_find(out, outlen, "token", sv, sizeof(sv), &iv));
		CHECK(ack_find(out, outlen, "issue_err", sv, sizeof(sv), &iv) && strcmp(sv, "bad_solution") == 0);
		/* solved from another TLS stack (here: another ALPN) */
		fb_tls_msg(&f, 4, "issue-token", "http/1.1", 2);
		fb_str(&f, "challenge", c1);
		fb_str(&f, "solution", sol);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "issue_err", sv, sizeof(sv), &iv) && strcmp(sv, "other_client") == 0);
		/* nothing sent at all */
		fb_tls_msg(&f, 5, "issue-token", "h2", 0);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "issue_err", sv, sizeof(sv), &iv) && strcmp(sv, "bad_challenge") == 0);
		CHECK(stt->issue_refused == 3 && stt->tokens_issued == 0);

		fb_tls_msg(&f, 6, "issue-token", "h2", 2);
		fb_str(&f, "challenge", c1);
		fb_str(&f, "solution", sol);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(!ack_find(out, outlen, "issue_err", sv, sizeof(sv), &iv));
		CHECK(ack_find(out, outlen, "token_ttl", sv, sizeof(sv), &iv) && iv == 7 * 86400);
		CHECK(ack_find(out, outlen, "token", sv, sizeof(sv), &iv) && strncmp(sv, "v1.", 3) == 0);
		CHECK(stt->tokens_issued == 1);

		/* the issued token is accepted on a scored request of the same client */
		fb_check(&f, 7, "198.51.100.7", "curl/8", "2.0", "h2", "", "", sv);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "token_ok", c2, sizeof(c2), &iv) && iv == 1);
		CHECK(ack_find(out, outlen, "score", c2, sizeof(c2), &iv) && iv == 0);
		CHECK(ack_find(out, outlen, "tok_rate", c2, sizeof(c2), &iv) && iv == 1);
		CHECK(ack_find(out, outlen, "tok_ips", c2, sizeof(c2), &iv) && iv == 1);
		CHECK(ack_find(out, outlen, "token_worn", c2, sizeof(c2), &iv) && iv == 0);
		fb_check(&f, 8, "198.51.100.7", "curl/8", "1.1", "http/1.1", "", "", sv);
		CHECK(bg_proto_handle(e, &st, f.buf, fb_len(&f), out, sizeof(out), &outlen, 10, 1000) == 0);
		CHECK(ack_find(out, outlen, "token_ok", c2, sizeof(c2), &iv) && iv == 0);
		bg_engine_free(e);
	}
}

/* A token is one client, and its price follows what it buys. */
static void test_token_cost(void)
{
	static const unsigned char nonce[8] = { 9, 8, 7, 6, 5, 4, 3, 2 }, nonce2[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
	struct bg_config cfg;
	struct bg_engine *e;
	struct bg_request r;
	struct bg_verdict v;
	const struct bg_stats *s;
	char ch[BG_MAX_CHALLENGE + 1], tok[BG_MAX_TOKEN + 1], tok2[BG_MAX_TOKEN + 1], tok3[BG_MAX_TOKEN + 1];
	struct bg_str n1, n2;
	unsigned bits;
	static const uint8_t hkey[16] = "unit-test-key-1";

	bg_config_defaults(&cfg);
	CHECK(cfg.token_rate_max == 60 && cfg.token_ips_max == 4 && cfg.w_token_worn == 0 && cfg.pow_bits_max == 20);
	bg_config_set(&cfg, "token_secret", "test-secret");
	cfg.pow_bits = 0;
	cfg.token_rate_max = 10;
	cfg.w_token_worn = 25;
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey); /* the estimate of distinct addresses depends on it */
	s = bg_engine_stats(e);

	/* the fingerprint, then two tokens for it: two clients */
	mkreq(&r, 1, "curl/8", "2.0", "h2", "", "");
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(bg_challenge_make(&cfg, v.fp, 1000, 0, nonce, ch, sizeof(ch)) > 0);
	CHECK(bg_challenge_redeem(&cfg, S(ch), S("0"), v.fp, 1000, tok, sizeof(tok)) == NULL);
	/* the same challenge redeemed later: another expiry, the same nonce, hence the same client */
	CHECK(bg_challenge_redeem(&cfg, S(ch), S("0"), v.fp, 1050, tok2, sizeof(tok2)) == NULL && strcmp(tok, tok2) != 0);
	CHECK(bg_token_check(&cfg, S(tok), v.fp, 1000, &n1) && bg_token_check(&cfg, S(tok2), v.fp, 1000, &n2));
	CHECK(n1.len == 16 && n2.len == 16 && memcmp(n1.p, n2.p, 16) == 0 && memcmp(n1.p, "0908070605040302", 16) == 0);
	CHECK(bg_challenge_make(&cfg, v.fp, 1000, 0, nonce2, ch, sizeof(ch)) > 0);
	CHECK(bg_challenge_redeem(&cfg, S(ch), S("0"), v.fp, 1000, tok3, sizeof(tok3)) == NULL);
	n1.len = 99;
	CHECK(!bg_token_check(&cfg, S("v1.junk"), v.fp, 1000, &n1) && n1.len == 99);

	/* no token: no token counter */
	CHECK(v.tok_rate == 0 && v.tok_ips == 0 && !v.token_worn);

	/* --- rate: the 11th request of a token is one too many --- */
	r.token = S(tok);
	for (unsigned i = 1; i <= 10; i++) {
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.token_ok && !v.token_worn && v.tok_rate == i && v.tok_ips == 1 && v.score == 0);
	}
	r.token = S(tok2);                       /* the replayed one counts with it */
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_ok && v.token_worn && v.tok_rate == 11);
	CHECK(v.score == 25 && strcmp(v.reason, "token_worn") == 0 && s->token_worn == 1);
	/* the other token of the same fingerprint is another client */
	r.token = S(tok3);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_ok && !v.token_worn && v.tok_rate == 1 && v.score == 0);
	/* a token that is not valid is not counted at all */
	r.token = S("v1.9999.0908070605040302.0000000000000000.00");
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(!v.token_ok && !v.token_worn && v.tok_rate == 0);
	/* the window slides: the token is fresh again */
	r.token = S(tok);
	bg_check_request(e, &r, &v, 10 + 2 * cfg.window_secs, 1000);
	CHECK(v.token_ok && !v.token_worn && v.tok_rate == 1);
	bg_engine_free(e);

	/* --- addresses: one token presented from more than 4 addresses --- */
	cfg.token_rate_max = 0;                  /* no limit on the rate */
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey); /* the estimate of distinct addresses depends on it */
	for (unsigned i = 1; i <= 4; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
		r.token = S(tok);
		bg_check_request(e, &r, &v, 10, 1000);
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(v.token_ok && !v.token_worn && v.tok_ips == i && v.tok_rate == 2 * i);
	}
	mkreq(&r, 5, "curl/8", "2.0", "h2", "", "");
	r.token = S(tok);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_worn && v.tok_ips == 5);
	cfg.token_ips_max = 0;                   /* no limit at all */
	bg_engine_set_config(e, &cfg);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_ok && !v.token_worn && v.tok_ips == 5);
	bg_engine_free(e);

	/* --- a worn token no longer exempts from the spread signal --- */
	bg_config_defaults(&cfg);
	bg_config_set(&cfg, "token_secret", "test-secret");
	cfg.pow_bits = 0;
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey); /* the estimate of distinct addresses depends on it */
	s = bg_engine_stats(e);
	mkreq(&r, 1, "curl/8", "2.0", "h2", "", "");
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(bg_challenge_make(&cfg, v.fp, 1000, 0, nonce, ch, sizeof(ch)) > 0);
	CHECK(bg_challenge_redeem(&cfg, S(ch), S("0"), v.fp, 1000, tok, sizeof(tok)) == NULL);
	/* quiet times: the plain difficulty */
	cfg.pow_bits = 14;
	bg_engine_set_config(e, &cfg);
	bits = bg_get_challenge(e, &r, ch, 10, 1000);
	CHECK(bits == 14 && strstr(ch, ".14.") != NULL && s->challenges_hard == 0);
	/* an attack: the fingerprint fails from 60 addresses */
	for (unsigned i = 2; i <= 60; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 10, 1000);
		fail_report(e, &v, "", 10);
	}
	CHECK(v.score == 80 && strcmp(v.reason, "fp_spread") == 0);
	/* a newcomer with a token is exempt... */
	mkreq(&r, 200, "curl/8", "2.0", "h2", "", "");
	r.token = S(tok);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_ok && !v.token_worn && v.score == 0);
	/* ... until the token goes round: from the 5th address on, it is scored like the rest */
	for (unsigned i = 201; i <= 203; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
		r.token = S(tok);
		bg_check_request(e, &r, &v, 10, 1000);
		CHECK(!v.token_worn && v.score == 0);
	}
	mkreq(&r, 204, "curl/8", "2.0", "h2", "", "");
	r.token = S(tok);
	bg_check_request(e, &r, &v, 10, 1000);
	CHECK(v.token_ok && v.token_worn && v.score == 80 && strcmp(v.reason, "fp_spread") == 0);

	/* and a token now costs pow_bits_max to this fingerprint... */
	bits = bg_get_challenge(e, &r, ch, 10, 1000);
	CHECK(bits == 20 && strstr(ch, ".20.") != NULL && s->challenges_hard == 1);
	/* ... not to another one */
	r.alpn = S("http/1.1");
	bits = bg_get_challenge(e, &r, ch, 10, 1000);
	CHECK(bits == 14 && s->challenges_hard == 1);
	r.alpn = S("h2");
	/* pow_bits_max below pow_bits: never lowers the difficulty */
	cfg.pow_bits_max = 10;
	bg_engine_set_config(e, &cfg);
	CHECK(bg_get_challenge(e, &r, ch, 10, 1000) == 14);
	cfg.pow_bits_max = 20;
	bg_engine_set_config(e, &cfg);
	/* once the window has passed, back to the plain difficulty */
	CHECK(bg_get_challenge(e, &r, ch, 10 + 2 * cfg.window_secs, 1000) == 14);
	bg_engine_free(e);

	/* --- half-way: between fp_ips_min and fp_ips_full the difficulty is in between --- */
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey); /* the estimate of distinct addresses depends on it */
	for (unsigned i = 1; i <= 24; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 10, 1000);
		fail_report(e, &v, "", 10);
	}
	bits = bg_get_challenge(e, &r, ch, 10, 1000);
	CHECK(bits > 14 && bits < 20);
	/* failures below fp_fail_pct_min: the plain difficulty, however many addresses */
	bg_engine_free(e);
	e = bg_engine_new(&cfg);
	bg_engine_set_hash_key(e, hkey); /* the estimate of distinct addresses depends on it */
	for (unsigned i = 1; i <= 60; i++) {
		mkreq(&r, i, "curl/8", "2.0", "h2", "", "");
		bg_check_request(e, &r, &v, 10, 1000);
	}
	CHECK(bg_get_challenge(e, &r, ch, 10, 1000) == 14);
	bg_engine_free(e);
}

int main(void)
{
#define RUN(t) do { printf("%s\n", #t); t(); } while (0)
	RUN(test_ja3);
	RUN(test_ja4);
	RUN(test_siphash);
	RUN(test_counters);
	RUN(test_fp_fallback);
	RUN(test_distinct_ips);
	RUN(test_window_length);
	RUN(test_lru_same_second);
	RUN(test_eviction);
	RUN(test_score);
	RUN(test_token);
	RUN(test_config);
	RUN(test_varint);
	RUN(test_proto);
	RUN(test_fingerprint_msg);
	RUN(test_replay);
	RUN(test_stage2);
	RUN(test_challenge);
	RUN(test_token_cost);
	printf("%d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
