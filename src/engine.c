/*
 * spoa-botguard - engine: fixed-size counter tables and score computation.
 * License: GPL v2 or later (see bg.h).
 *
 * Four set-associative tables (BG_WAYS ways), allocated once:
 *   - per TLS fingerprint (with a distinct-address counter),
 *   - per key_a, per key_b,
 *   - per (fingerprint, address) pair: successful actions, so that the spread
 *     signal is not applied to addresses already known to succeed.
 * Each entry holds BG_SLOTS time slots; the sliding window is the sum of the
 * slots still alive. When a set is full, an expired entry is recycled first,
 * otherwise the least recently used one.
 * Only a 64-bit secret-keyed hash of each key is kept: no received string is
 * ever stored.
 */
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "bg.h"

struct centry {
	uint64_t key;                 /* hash of the key; 0 = free entry */
	uint64_t last_slot;           /* absolute number of the most recent slot */
	uint64_t last_seen;           /* access sequence number of the table, for LRU eviction */
	uint32_t ev[BG_SLOTS];        /* events per slot */
	uint32_t fail[BG_SLOTS];      /* failures per slot */
};

#define IPWORDS (BG_IPBITS / 64)

struct fpentry {
	struct centry c;              /* must stay first */
	uint32_t denied[BG_SLOTS];    /* requests refused by HAProxy, per slot */
	uint64_t ips[BG_SLOTS][IPWORDS]; /* linear counting of addresses, per slot */
};

struct table {
	char     *mem;
	size_t    esize;
	uint32_t  nsets;              /* power of 2 */
	bool      has_ips;
	uint64_t  seq;                /* access counter: timestamps in seconds cannot order accesses */
	uint64_t *evictions;
};

struct bg_engine {
	struct bg_config cfg;
	struct bg_stats  stats;
	struct bg_md    *md;
	uint8_t          hkey[16];
	struct table     fp, ka, kb, pair, tok;
};

/* ------------------------------------------------------------------ */
/* SipHash-2-4 (Aumasson & Bernstein), straightforward implementation.*/
/* ------------------------------------------------------------------ */
#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
	v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
	v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
	v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
	v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
} while (0)

static uint64_t le64(const uint8_t *p)
{
	uint64_t v = 0;

	for (int i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

uint64_t bg_siphash(const uint8_t key[16], const void *data, size_t len)
{
	const uint8_t *in = data;
	uint64_t k0 = le64(key), k1 = le64(key + 8);
	uint64_t v0 = 0x736f6d6570736575ULL ^ k0, v1 = 0x646f72616e646f6dULL ^ k1;
	uint64_t v2 = 0x6c7967656e657261ULL ^ k0, v3 = 0x7465646279746573ULL ^ k1;
	uint64_t b = (uint64_t)len << 56, m;
	size_t blocks = len / 8, left = len & 7;

	for (size_t i = 0; i < blocks; i++) {
		m = le64(in + 8 * i);
		v3 ^= m;
		SIPROUND; SIPROUND;
		v0 ^= m;
	}
	for (size_t i = 0; i < left; i++)
		b |= (uint64_t)in[8 * blocks + i] << (8 * i);
	v3 ^= b;
	SIPROUND; SIPROUND;
	v0 ^= b;
	v2 ^= 0xff;
	SIPROUND; SIPROUND; SIPROUND; SIPROUND;
	return v0 ^ v1 ^ v2 ^ v3;
}

/* ------------------------------------------------------------------ */
/* Tables                                                              */
/* ------------------------------------------------------------------ */
static int table_init(struct table *t, uint32_t nsets, size_t esize, bool has_ips, uint64_t *evictions)
{
	t->mem = calloc((size_t)nsets * BG_WAYS, esize);
	if (!t->mem)
		return -1;
	t->esize = esize;
	t->nsets = nsets;
	t->has_ips = has_ips;
	t->evictions = evictions;
	return 0;
}

static void table_reset(struct table *t)
{
	memset(t->mem, 0, (size_t)t->nsets * BG_WAYS * t->esize);
	t->seq = 0;
}

/* Advances the entry to slot <cur>, clearing the slots that have expired. */
static void entry_advance(const struct table *t, struct centry *e, uint64_t cur)
{
	uint64_t gap;

	if (cur <= e->last_slot)
		return;
	gap = cur - e->last_slot;
	if (gap > BG_SLOTS)
		gap = BG_SLOTS;
	for (uint64_t i = 0; i < gap; i++) {
		unsigned idx = (unsigned)((cur - i) % BG_SLOTS);

		e->ev[idx] = 0;
		e->fail[idx] = 0;
		if (t->has_ips) {
			((struct fpentry *)e)->denied[idx] = 0;
			memset(((struct fpentry *)e)->ips[idx], 0, sizeof(uint64_t) * IPWORDS);
		}
	}
	e->last_slot = cur;
}

static struct centry *table_get(struct table *t, uint64_t key, uint64_t cur, bool create)
{
	char *set;
	struct centry *victim = NULL;
	bool victim_dead = false;

	if (key == 0)
		key = 1;
	set = t->mem + (size_t)(key & (t->nsets - 1)) * BG_WAYS * t->esize;
	for (int w = 0; w < BG_WAYS; w++) {
		struct centry *e = (struct centry *)(set + (size_t)w * t->esize);
		bool dead;

		if (e->key == key) {
			entry_advance(t, e, cur);
			e->last_seen = ++t->seq;
			return e;
		}
		dead = e->key == 0 || (cur > e->last_slot && cur - e->last_slot >= BG_SLOTS);
		if (dead) {
			if (!victim_dead) {
				victim = e;
				victim_dead = true;
			}
		} else if (!victim_dead && (!victim || e->last_seen < victim->last_seen)) {
			victim = e;
		}
	}
	if (!create)
		return NULL;
	if (!victim_dead)
		(*t->evictions)++;
	memset(victim, 0, t->esize);
	victim->key = key;
	victim->last_slot = cur;
	victim->last_seen = ++t->seq;
	return victim;
}

static uint32_t sum_slots(const uint32_t *a)
{
	uint64_t s = 0;

	for (int i = 0; i < BG_SLOTS; i++)
		s += a[i];
	return s > UINT32_MAX ? UINT32_MAX : (uint32_t)s;
}

static void bump(uint32_t *c)
{
	if (*c != UINT32_MAX)
		(*c)++;
}

/* Estimate of the number of distinct addresses (linear counting over the
 * union of the slots): n ~= -m * ln(zeros / m). Exact to within +/-1 for small
 * numbers, saturates around m*ln(m) (~3200) when all bits are set. */
static uint32_t fp_ips_estimate(const struct fpentry *f)
{
	unsigned ones = 0;

	for (int w = 0; w < IPWORDS; w++) {
		uint64_t u = 0;

		for (int s = 0; s < BG_SLOTS; s++)
			u |= f->ips[s][w];
		ones += (unsigned)__builtin_popcountll(u);
	}
	if (ones == BG_IPBITS)
		return (uint32_t)(BG_IPBITS * log((double)BG_IPBITS));
	return (uint32_t)lround(-(double)BG_IPBITS * log((double)(BG_IPBITS - ones) / BG_IPBITS));
}

/* ------------------------------------------------------------------ */
/* Engine                                                             */
/* ------------------------------------------------------------------ */
/* Absolute number of the slot that contains <mono_now>. The window is split
 * into BG_SLOTS slots whose boundaries are computed from the whole window, so
 * that a window that is not a multiple of BG_SLOTS keeps its length
 * (window_secs >= BG_SLOTS is enforced by the configuration). */
static uint64_t slot_of(const struct bg_engine *eng, uint64_t mono_now)
{
	return mono_now * BG_SLOTS / eng->cfg.window_secs;
}

struct bg_engine *bg_engine_new(const struct bg_config *cfg)
{
	struct bg_engine *eng = calloc(1, sizeof(*eng));

	if (!eng)
		return NULL;
	eng->md = bg_md_new();
	if (!eng->md ||
	    getrandom(eng->hkey, sizeof(eng->hkey), 0) != (ssize_t)sizeof(eng->hkey) ||
	    table_init(&eng->fp, BG_FP_SETS, sizeof(struct fpentry), true, &eng->stats.evict_fp) ||
	    table_init(&eng->ka, BG_KEY_SETS, sizeof(struct centry), false, &eng->stats.evict_key_a) ||
	    table_init(&eng->kb, BG_KEY_SETS, sizeof(struct centry), false, &eng->stats.evict_key_b) ||
	    table_init(&eng->pair, BG_KEY_SETS, sizeof(struct centry), false, &eng->stats.evict_pair) ||
	    table_init(&eng->tok, BG_TOK_SETS, sizeof(struct fpentry), true, &eng->stats.evict_tok)) {
		bg_engine_free(eng);
		return NULL;
	}
	eng->cfg = *cfg;
	return eng;
}

void bg_engine_set_hash_key(struct bg_engine *eng, const uint8_t key[16])
{
	memcpy(eng->hkey, key, sizeof(eng->hkey));
}

void bg_engine_free(struct bg_engine *eng)
{
	if (!eng)
		return;
	bg_md_free(eng->md);
	free(eng->fp.mem);
	free(eng->ka.mem);
	free(eng->kb.mem);
	free(eng->pair.mem);
	free(eng->tok.mem);
	free(eng);
}

void bg_engine_set_config(struct bg_engine *eng, const struct bg_config *cfg)
{
	if (cfg->window_secs != eng->cfg.window_secs) {
		table_reset(&eng->fp);
		table_reset(&eng->ka);
		table_reset(&eng->kb);
		table_reset(&eng->pair);
		table_reset(&eng->tok);
	}
	eng->cfg = *cfg;
}

const struct bg_config *bg_engine_config(const struct bg_engine *eng) { return &eng->cfg; }
const struct bg_stats *bg_engine_stats(const struct bg_engine *eng) { return &eng->stats; }

static uint64_t key_hash(const struct bg_engine *eng, struct bg_str s)
{
	return bg_siphash(eng->hkey, s.p, s.len > BG_MAX_KEY ? BG_MAX_KEY : s.len);
}

/* Key of the (fingerprint, address) pair. */
static uint64_t pair_hash(const struct bg_engine *eng, struct bg_str fp, const uint8_t *src, unsigned src_len)
{
	uint8_t buf[BG_FP_MAX + 16];
	size_t n = fp.len > BG_FP_MAX ? BG_FP_MAX : fp.len;

	memcpy(buf, fp.p, n);
	memcpy(buf + n, src, src_len > 16 ? 16 : src_len);
	return bg_siphash(eng->hkey, buf, n + (src_len > 16 ? 16 : src_len));
}

static bool str_eq(struct bg_str s, const char *lit)
{
	size_t n = strlen(lit);

	return s.len == n && memcmp(s.p, lit, n) == 0;
}

static bool str_contains(struct bg_str s, const char *needle)
{
	size_t n = strlen(needle);
	size_t len = s.len > BG_MAX_UA ? BG_MAX_UA : s.len;

	if (n == 0 || len < n)
		return false;
	for (size_t i = 0; i + n <= len; i++)
		if (s.p[i] == needle[0] && memcmp(s.p + i, needle, n) == 0)
			return true;
	return false;
}

/* Signal 2, crude version: the client presents itself as a mainstream browser
 * (they all negotiate HTTP/2 when the server offers it) but speaks HTTP/1.x
 * or did not negotiate h2/h3 via ALPN. Assumes that the HAProxy bind line
 * advertises "alpn h2,http/1.1". */
static bool ua_incoherent(const struct bg_request *r)
{
	bool browser = str_contains(r->ua, "Chrome/") || str_contains(r->ua, "Firefox/") ||
	               str_contains(r->ua, "Safari/");
	bool http1 = r->http_ver.len >= 2 && r->http_ver.p[0] == '1' && r->http_ver.p[1] == '.';
	bool alpn_h2 = str_eq(r->alpn, "h2") || str_eq(r->alpn, "h3");

	return browser && (http1 || !alpn_h2);
}

/* 0 below <lo>, <w> from <hi> upwards, linear in between. */
static unsigned ramp(unsigned w, uint32_t n, unsigned lo, unsigned hi)
{
	if (n < lo)
		return 0;
	if (n >= hi)
		return w;
	return (unsigned)((uint64_t)w * (n - lo + 1) / (hi - lo + 1));
}

/* JA3 for comparison; the counting fingerprint is the sorted variant (ja4ns),
 * stable even when the client shuffles the order of its extensions; failing
 * that, JA3. Both strings are left empty when nothing can be computed. */
static void fingerprints(struct bg_engine *eng, const struct bg_request *req,
                         char fp[BG_FP_MAX + 1], char ja3[BG_FP_HEX_LEN + 1])
{
	struct bg_ja4_in j4 = {
		.hello_ver = req->tls_ver, .neg_proto = req->tls_proto,
		.has_versions = req->has_versions, .versions = req->versions,
		.ciphers = req->ciphers, .exts = req->exts, .alpn = req->alpn,
		.has_sigalgs = req->has_sigalgs, .sigalgs = req->sigalgs,
	};

	fp[0] = ja3[0] = '\0';
	if (!req->has_tls_ver)
		return;
	if (bg_ja3(eng->md, req->tls_ver, req->ciphers, req->exts, req->groups, req->ecfmt, ja3) != 0)
		ja3[0] = '\0';
	if (bg_ja4(eng->md, &j4, fp) != 0)
		memcpy(fp, ja3, BG_FP_HEX_LEN + 1);
}

void bg_fingerprint(struct bg_engine *eng, const struct bg_request *req,
                    char fp[BG_FP_MAX + 1], char ja3[BG_FP_HEX_LEN + 1])
{
	eng->stats.fingerprints++;
	fingerprints(eng, req, fp, ja3);
	if (fp[0] == '\0')
		eng->stats.fp_invalid++;
}

/* Is signal 1 pointing at this fingerprint? Its condition, without the
 * exemptions, which belong to one request. */
static bool fp_suspect(const struct bg_config *c, uint32_t rate, uint32_t denied, uint32_t fails)
{
	uint32_t answered = rate > denied ? rate - denied : 0;

	return answered && (uint64_t)fails * 100 >= (uint64_t)answered * c->fp_fail_pct_min;
}

unsigned bg_get_challenge(struct bg_engine *eng, const struct bg_request *req,
                          char challenge[BG_MAX_CHALLENGE + 1], uint64_t mono_now, uint64_t wall_now)
{
	const struct bg_config *c = &eng->cfg;
	char fp[BG_FP_MAX + 1], ja3[BG_FP_HEX_LEN + 1];
	unsigned char nonce[8];
	unsigned bits = c->pow_bits;
	struct fpentry *f;

	eng->stats.challenges++;
	challenge[0] = '\0';
	fingerprints(eng, req, fp, ja3);
	if (fp[0] == '\0') {
		eng->stats.fp_invalid++;
		return 0;
	}
	/* The price follows what a token buys: nothing more than pow_bits in
	 * quiet times, up to pow_bits_max while the fingerprint is spread over
	 * many addresses and mostly failing. No entry is created here. */
	f = (struct fpentry *)table_get(&eng->fp, key_hash(eng, (struct bg_str){ fp, strlen(fp) }),
	                                slot_of(eng, mono_now), false);
	if (f && c->pow_bits_max > c->pow_bits && fp_suspect(c, sum_slots(f->c.ev), sum_slots(f->denied), sum_slots(f->c.fail)))
		bits += ramp(c->pow_bits_max - c->pow_bits, fp_ips_estimate(f), c->fp_ips_min, c->fp_ips_full);
	if (getrandom(nonce, sizeof(nonce), 0) != (ssize_t)sizeof(nonce) ||
	    bg_challenge_make(c, fp, wall_now, bits, nonce, challenge, BG_MAX_CHALLENGE + 1) < 0) {
		challenge[0] = '\0';
		return 0;
	}
	if (bits > c->pow_bits)
		eng->stats.challenges_hard++;
	return bits;
}

const char *bg_issue_token(struct bg_engine *eng, const struct bg_request *req,
                           char token[BG_MAX_TOKEN + 1], uint64_t wall_now)
{
	char fp[BG_FP_MAX + 1], ja3[BG_FP_HEX_LEN + 1];
	const char *why;

	token[0] = '\0';
	fingerprints(eng, req, fp, ja3);
	if (fp[0] == '\0')
		eng->stats.fp_invalid++;
	why = bg_challenge_redeem(&eng->cfg, req->challenge, req->solution, fp, wall_now,
	                          token, BG_MAX_TOKEN + 1);
	if (why) {
		token[0] = '\0';
		eng->stats.issue_refused++;
	} else {
		eng->stats.tokens_issued++;
	}
	return why;
}

void bg_check_request(struct bg_engine *eng, const struct bg_request *req,
                      struct bg_verdict *v, uint64_t mono_now, uint64_t wall_now)
{
	const struct bg_config *c = &eng->cfg;
	uint64_t cur = slot_of(eng, mono_now);
	unsigned idx = (unsigned)(cur % BG_SLOTS);
	unsigned pts, best = 0, total = 0;

	memset(v, 0, sizeof(*v));
	v->reason = "-";
	eng->stats.checks++;

	if (req->fp_given.len && req->fp_given.len <= BG_FP_MAX)
		memcpy(v->fp, req->fp_given.p, req->fp_given.len); /* v is zeroed: NUL-terminated */
	else
		fingerprints(eng, req, v->fp, v->ja3);
	if (v->fp[0] == '\0') {
		eng->stats.fp_invalid++;
	} else {
		struct bg_str fps = { v->fp, strlen(v->fp) };
		struct centry *pe;
		struct fpentry *f = (struct fpentry *)table_get(&eng->fp, key_hash(eng, fps), cur, true);

		bump(&f->c.ev[idx]);
		if (req->src_len) {
			uint64_t h = bg_siphash(eng->hkey, req->src, req->src_len) % BG_IPBITS;

			f->ips[idx][h / 64] |= 1ULL << (h % 64);
		}
		v->fp_rate = sum_slots(f->c.ev);
		v->fp_fails = sum_slots(f->c.fail);
		v->fp_denied = sum_slots(f->denied);
		v->fp_ips = fp_ips_estimate(f);
		if (req->src_len &&
		    (pe = table_get(&eng->pair, pair_hash(eng, fps, req->src, req->src_len), cur, false)))
			v->src_ok = sum_slots(pe->ev);
	}

	/* --- per-key counters --- */
	if (req->key_a.len) {
		struct centry *e = table_get(&eng->ka, key_hash(eng, req->key_a), cur, true);

		bump(&e->ev[idx]);
		v->key_a_rate = sum_slots(e->ev);
		v->key_a_fails = sum_slots(e->fail);
	}
	if (req->key_b.len) {
		struct centry *e = table_get(&eng->kb, key_hash(eng, req->key_b), cur, true);

		bump(&e->ev[idx]);
		v->key_b_rate = sum_slots(e->ev);
	}

	/* --- token --- */
	{
		struct bg_str nonce;

		v->token_ok = bg_token_check(c, req->token, v->fp, wall_now, &nonce);
		if (v->token_ok) {
			/* One issued token is one client: count what presents it.
			 * Only a valid token gets an entry, so each entry cost its
			 * holder a proof of work. */
			struct fpentry *t = (struct fpentry *)table_get(&eng->tok, key_hash(eng, nonce), cur, true);

			bump(&t->c.ev[idx]);
			if (req->src_len) {
				uint64_t h = bg_siphash(eng->hkey, req->src, req->src_len) % BG_IPBITS;

				t->ips[idx][h / 64] |= 1ULL << (h % 64);
			}
			v->tok_rate = sum_slots(t->c.ev);
			v->tok_ips = fp_ips_estimate(t);
			v->token_worn = (c->token_rate_max && v->tok_rate > c->token_rate_max) ||
			                (c->token_ips_max && v->tok_ips > c->token_ips_max);
			if (v->token_worn)
				eng->stats.token_worn++;
		}
	}
	if (v->token_ok)
		eng->stats.token_valid++;
	else if (req->token.len)
		eng->stats.token_invalid++;
	else
		eng->stats.token_absent++;

	/* --- score: sum of the signals, capped at 100; reason = dominant signal --- */
#define SIGNAL(points, name) do { \
	pts = (points); total += pts; \
	if (pts > best) { best = pts; v->reason = (name); } \
} while (0)

	/* 1. spread: many addresses for a fingerprint that mostly fails.
	 * A stable fingerprint is shared by all users of a given browser: this
	 * signal is therefore not applied to a request carrying a valid token, nor
	 * to an address that has already succeeded at an action with this
	 * fingerprint. The failures are weighed against the requests that were
	 * answered: a refused one says nothing either way. */
	if (!(c->fp_spread_exempt && ((v->token_ok && !v->token_worn) || v->src_ok)) &&
	    fp_suspect(c, v->fp_rate, v->fp_denied, v->fp_fails))
		SIGNAL(ramp(c->w_fp_spread, v->fp_ips, c->fp_ips_min, c->fp_ips_full), "fp_spread");
	/* 2. identity inconsistency */
	if (ua_incoherent(req))
		SIGNAL(c->w_ua_incoherent, "ua_incoherent");
	/* 3. no valid token, where one is expected */
	if (!v->token_ok && !req->token_optional)
		SIGNAL(c->w_no_token, "no_token");
	/* 3b. a token used as no single client would */
	if (v->token_worn)
		SIGNAL(c->w_token_worn, "token_worn");
	/* 4a. failures on the same key_a */
	SIGNAL(ramp(c->w_key_a_fail, v->key_a_fails, c->key_a_fail_min, c->key_a_fail_full), "key_a_fail");
	/* 4b. actions on the same key_b */
	SIGNAL(ramp(c->w_key_b_rate, v->key_b_rate, c->key_b_rate_min, c->key_b_rate_full), "key_b_rate");
#undef SIGNAL

	v->score = total > 100 ? 100 : total;
	if (v->score >= 50)
		eng->stats.score_ge50++;
	if (v->score >= 80)
		eng->stats.score_ge80++;
}

static bool str_is(struct bg_str s, const char *lit)
{
	return s.len == strlen(lit) && memcmp(s.p, lit, s.len) == 0;
}

int bg_report_outcome(const struct bg_report *rep)
{
	if (rep->outcome.len) {
		if (str_is(rep->outcome, "ok"))
			return 1;
		return str_is(rep->outcome, "failed") ? -1 : 0;
	}
	if (rep->status >= 200 && rep->status < 400)
		return 1;
	return (rep->status == 401 || rep->status == 403) ? -1 : 0;
}

void bg_report_response(struct bg_engine *eng, const struct bg_report *rep, uint64_t mono_now)
{
	uint64_t cur = slot_of(eng, mono_now);
	unsigned idx = (unsigned)(cur % BG_SLOTS);
	struct centry *e;
	int outcome = bg_report_outcome(rep);

	eng->stats.reports++;
	if (rep->denied) {
		eng->stats.denied++;
		if (rep->fp.len && rep->fp.len <= BG_FP_MAX &&
		    (e = table_get(&eng->fp, key_hash(eng, rep->fp), cur, false))) {
			struct fpentry *f = (struct fpentry *)e;
			unsigned prev = (unsigned)((cur + BG_SLOTS - 1) % BG_SLOTS);

			/* The refusal follows its check by a moment, during which
			 * the slot may have turned. It is counted where its request
			 * was, so that both leave the window together: in the slot
			 * before when this one has no request left to refuse. */
			if (f->denied[idx] >= e->ev[idx] && f->denied[prev] < e->ev[prev])
				idx = prev;
			bump(&f->denied[idx]);
		}
		return;
	}
	/* a success is recorded for the (fingerprint, address) pair */
	if (outcome > 0 && rep->fp.len && rep->fp.len <= BG_FP_MAX && rep->src_len) {
		e = table_get(&eng->pair, pair_hash(eng, rep->fp, rep->src, rep->src_len), cur, true);
		bump(&e->ev[idx]);
	}
	if (outcome >= 0)
		return;
	eng->stats.failures_counted++;
	/* no creation here: the entry exists if check-request was handled */
	if (rep->fp.len && rep->fp.len <= BG_FP_MAX &&
	    (e = table_get(&eng->fp, key_hash(eng, rep->fp), cur, false)))
		bump(&e->fail[idx]);
	if (rep->key_a.len &&
	    (e = table_get(&eng->ka, key_hash(eng, rep->key_a), cur, false)))
		bump(&e->fail[idx]);
}
