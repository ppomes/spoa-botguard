/*
 * spoa-botguard - SPOE agent that scores sensitive requests (prototype).
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 *
 * Shared types, limits and interfaces.
 */
#ifndef BG_H
#define BG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ------------------------------------------------------------------ */
/* Fixed limits. Any longer input is truncated or rejected; no        */
/* allocation depends on the size of an input.                        */
/* ------------------------------------------------------------------ */
#define BG_MAX_FRAME      16380u /* max size of a SPOP frame (excluding the 4 length bytes) */
#define BG_MAX_REPLY      2048u  /* upper bound of a reply (HELLO, ACK, DISCONNECT) */
#define BG_MAX_CONNS      128    /* simultaneous HAProxy connections */
#define BG_MAX_TLS_FIELD  4096u  /* max length of a decimal TLS list; beyond that: no fingerprint */
#define BG_MAX_KEY        256u   /* bytes of key_a / key_b taken into account (the rest is ignored) */
#define BG_MAX_UA         512u   /* bytes of the User-Agent examined */
#define BG_MAX_TOKEN      256u   /* max length of a token; beyond that: invalid */
#define BG_MAX_CHALLENGE  160u   /* max length of a challenge; beyond that: invalid */
#define BG_MAX_SOLUTION   20u    /* max length of the answer to a challenge */
#define BG_FP_HEX_LEN     32     /* MD5 in hexadecimal (JA3) */
#define BG_FP_MAX         40     /* max length of the counting fingerprint (ja4ns = 36) */

/* Counter tables: number of sets (power of 2) x BG_WAYS ways. */
#define BG_WAYS           4
#define BG_FP_SETS        1024u   /* 4096 fingerprints tracked    (~1.9 MB) */
#define BG_KEY_SETS       16384u  /* 65536 keys tracked per table (~4.7 MB each) */
#define BG_TOK_SETS       2048u   /* 8192 tokens tracked          (~3.8 MB) */
#define BG_SLOTS          6       /* the sliding window is split into 6 slots */
#define BG_IPBITS         512     /* bits of the distinct-address counter, per slot */

/* A received string: pointer into the frame, never copied nor NUL-terminated. */
struct bg_str {
	const char *p;
	size_t      len;
};

/* ------------------------------------------------------------------ */
/* Configuration: window and score weights (see botguard.conf).       */
/* The default values are all in config.c.                            */
/* ------------------------------------------------------------------ */
struct bg_config {
	unsigned window_secs;        /* sliding window of the counters */

	/* Signal 1: one fingerprint spread over many addresses, with failures */
	unsigned w_fp_spread;        /* max points */
	unsigned fp_ips_min;         /* number of addresses at which the signal starts */
	unsigned fp_ips_full;        /* number of addresses giving all the points */
	unsigned fp_fail_pct_min;    /* minimum failure rate (%) of the fingerprint */

	/* 1 = signal 1 does not apply to a request carrying a valid token, nor to
	 * an address that has already succeeded at an action with this fingerprint. */
	unsigned fp_spread_exempt;

	/* Signal 2: identity inconsistency (browser UA without HTTP/2) */
	unsigned w_ua_incoherent;

	/* Signal 3: no valid token (0 = observe only) */
	unsigned w_no_token;

	/* Signal 4a: failures on the same key_a (across all addresses) */
	unsigned w_key_a_fail;
	unsigned key_a_fail_min;
	unsigned key_a_fail_full;

	/* Signal 4b: actions on the same key_b */
	unsigned w_key_b_rate;
	unsigned key_b_rate_min;
	unsigned key_b_rate_full;

	/* HMAC secret for tokens (empty = no token is valid) */
	char     token_secret[128];
	size_t   token_secret_len;

	/* A token is one client: beyond these limits over the window it is
	 * "worn" and no longer exempts from signal 1 (0 = no limit). */
	unsigned token_rate_max;     /* scored requests carrying the same token */
	unsigned token_ips_max;      /* distinct addresses presenting the same token */
	unsigned w_token_worn;       /* points for a worn token (0 = observe only) */

	/* Issuing tokens against a proof of work */
	unsigned pow_bits;           /* leading zero bits asked of the digest */
	unsigned pow_bits_max;       /* ... for a fingerprint that signal 1 is pointing at */
	unsigned challenge_ttl;      /* seconds given to solve a challenge */
	unsigned token_ttl;          /* lifetime of an issued token, in seconds */
};

void bg_config_defaults(struct bg_config *cfg);
/* Loads a "key = value" file. 0 if OK, -1 otherwise (message in err). */
int  bg_config_load(struct bg_config *cfg, const char *path, char *err, size_t errlen);
/* Applies one "key = value" line (also used by the tests). */
int  bg_config_set(struct bg_config *cfg, const char *key, const char *val);

/* ------------------------------------------------------------------ */
/* JA3 fingerprint                                                    */
/* ------------------------------------------------------------------ */
struct bg_md;  /* reusable digest context (OpenSSL) */
struct bg_md *bg_md_new(void);
void          bg_md_free(struct bg_md *md);
struct evp_md_ctx_st *bg_md_ctx(struct bg_md *md);
const struct evp_md_st *bg_md_sha256(struct bg_md *md);

/* Computes MD5("ver,ciphers,exts,groups,ecfmt") as hex into out (33 bytes).
 * The lists must be decimal numbers separated by '-' (the format produced by
 * be2dec(-,N)). Returns 0 if OK, -1 if a list is invalid or too long (out is
 * then the empty string). */
int bg_ja3(struct bg_md *md, int64_t tls_ver, struct bg_str ciphers, struct bg_str exts,
           struct bg_str groups, struct bg_str ecfmt, char out[BG_FP_HEX_LEN + 1]);

/* JA4-style fingerprint (see ja4.c). With HAProxy 2.8 it is an approximation
 * ("ja4ns"): has_sigalgs and has_versions stay false. */
struct bg_ja4_in {
	int64_t       hello_ver;     /* version from the ClientHello header */
	struct bg_str neg_proto;     /* negotiated version ("TLSv1.3"), used for lack of better */
	bool          has_versions;  /* content of supported_versions provided */
	struct bg_str versions;
	struct bg_str ciphers, exts; /* decimal lists separated by '-' */
	struct bg_str alpn;          /* first ALPN offered, or failing that the negotiated ALPN */
	bool          has_sigalgs;   /* signature algorithms provided */
	struct bg_str sigalgs;
};
int bg_ja4(struct bg_md *md, const struct bg_ja4_in *in, char out[BG_FP_MAX + 1]);

/* ------------------------------------------------------------------ */
/* Challenge token (verification only; issuing is outside the prototype)      */
/* Format: v1.<unix expiry>.<hex nonce>.<link>.<signature>                    */
/*   link      = first 16 hex digits of SHA-256(fingerprint)                  */
/*   signature = HMAC-SHA-256(secret, "v1.<exp>.<nonce>.<link>") as hex       */
/* ------------------------------------------------------------------ */
/* Same as bg_token_verify(); for a valid token, <nonce> (if not NULL) is
 * set to its nonce, inside <token>: what identifies one issued token. */
bool bg_token_check(const struct bg_config *cfg, struct bg_str token,
                    const char *fp, uint64_t wall_now, struct bg_str *nonce);
bool bg_token_verify(const struct bg_config *cfg, struct bg_str token,
                     const char *fp, uint64_t wall_now);
/* Mints a token (tests and the -m command-line option). Returns the length or -1. */
int  bg_token_mint(const struct bg_config *cfg, const char *fp, uint64_t expires,
                   const char *nonce_hex, char *out, size_t outlen);

/* Challenge: "c1.expiry.nonce.bits.link.signature". The client must find a
 * solution such that SHA-256("<challenge>.<solution>") starts with <bits> zero
 * bits. Nothing is stored: the challenge is signed, and bound to the client's
 * fingerprint like the token.
 * Makes a challenge of <bits> bits from 8 random bytes. Returns the length or -1. */
int bg_challenge_make(const struct bg_config *cfg, const char *fp, uint64_t wall_now,
                      unsigned bits, const unsigned char nonce[8], char *out, size_t outlen);
/* Checks a challenge and its solution and, if they hold, mints the token into
 * out. Returns NULL, or the reason for the refusal (a static string). The
 * token takes the nonce of the challenge: a solution replayed while the
 * challenge lasts gives the same client identity, not a new one. */
const char *bg_challenge_redeem(const struct bg_config *cfg, struct bg_str challenge,
                                struct bg_str solution, const char *fp, uint64_t wall_now,
                                char *out, size_t outlen);

/* ------------------------------------------------------------------ */
/* Engine: counters and score                                         */
/* ------------------------------------------------------------------ */
struct bg_request {
	uint8_t       src[16];
	unsigned      src_len;       /* 0 (absent), 4 or 16 */
	bool          has_tls_ver;
	int64_t       tls_ver;
	struct bg_str ciphers, exts, groups, ecfmt;
	struct bg_str tls_proto;     /* negotiated TLS version */
	bool          has_sigalgs, has_versions; /* only provided by HAProxy >= 3.2 */
	struct bg_str sigalgs, versions;
	struct bg_str alpn, http_ver, ua, hdr_names, method, path;
	struct bg_str key_a, key_b, token;
	struct bg_str challenge, solution; /* issue-token only */
	/* Set by "token_required=false": this request is not expected to carry a
	 * token, so the lack of one adds nothing to its score. The token is
	 * verified all the same. Absent: a token is expected. */
	bool          token_optional;
	/* Replay only (never set from a frame): the counting fingerprint as it
	 * was logged, used instead of computing one from the TLS fields. */
	struct bg_str fp_given;
};

struct bg_verdict {
	char        fp[BG_FP_MAX + 1];       /* counting fingerprint: ja4ns, failing that JA3 */
	char        ja3[BG_FP_HEX_LEN + 1];  /* JA3, returned for comparison */
	uint32_t    src_ok;                  /* successful actions from this address with this fingerprint */
	unsigned    score;           /* 0..100 */
	const char *reason;          /* dominant reason, static string */
	bool        token_ok;
	bool        token_worn;      /* valid, but used beyond the limits of one client */
	uint32_t    tok_rate, tok_ips; /* requests and distinct addresses for this token */
	uint32_t    fp_rate, fp_fails, fp_ips;
	uint32_t    fp_denied;       /* requests of this fingerprint that HAProxy refused */
	uint32_t    key_a_rate, key_a_fails;
	uint32_t    key_b_rate;
};

struct bg_report {
	int64_t       status;
	uint8_t       src[16];
	unsigned      src_len;
	struct bg_str fp, key_a, key_b;
	/* What the application says of the action, when HAProxy passes it on:
	 * "ok" or "failed" decide, any other value means "neither" (a step that
	 * settles nothing), and an empty one leaves the decision to the status. */
	struct bg_str outcome;
	/* The "report-denied" message: HAProxy refused the request, which
	 * therefore tells nothing (see below). Never set from what the
	 * application says: an application that answers has answered. */
	bool          denied;
};

/* How a response counts: 1 = success, -1 = failure, 0 = neither. Without an
 * outcome, 2xx/3xx is a success and 401/403 a failure. */
int bg_report_outcome(const struct bg_report *rep);

struct bg_stats {
	uint64_t checks, reports, failures_counted;
	uint64_t denied;             /* reports of a request refused by HAProxy */
	uint64_t fingerprints;       /* "fingerprint" messages: no counter, no score */
	uint64_t fp_invalid;         /* check-request or fingerprint with no computable fingerprint */
	uint64_t evict_fp, evict_key_a, evict_key_b, evict_pair; /* evictions of entries still alive */
	uint64_t score_ge50, score_ge80;
	/* check-request by token: valid, present but not valid, absent */
	uint64_t token_valid, token_invalid, token_absent;
	uint64_t challenges, tokens_issued, issue_refused;
	uint64_t challenges_hard;    /* challenges made harder than pow_bits */
	uint64_t token_worn, evict_tok;
};

struct bg_engine;
struct bg_engine *bg_engine_new(const struct bg_config *cfg);
void bg_engine_free(struct bg_engine *eng);
/* Replaces the configuration; the counters are reset if the window changes. */
void bg_engine_set_config(struct bg_engine *eng, const struct bg_config *cfg);
const struct bg_config *bg_engine_config(const struct bg_engine *eng);
const struct bg_stats  *bg_engine_stats(const struct bg_engine *eng);
/* For the tests and the replay only: replaces the random hash key drawn by
 * bg_engine_new(). To be called before the first request, since stored hashes
 * depend on it. */
void bg_engine_set_hash_key(struct bg_engine *eng, const uint8_t key[16]);

/* mono_now: seconds of a monotonic clock; wall_now: Unix seconds. */
void bg_check_request(struct bg_engine *eng, const struct bg_request *req,
                      struct bg_verdict *v, uint64_t mono_now, uint64_t wall_now);
/* A refused request ("denied") is neither a success nor a failure: it was
 * never answered. It is only taken out of the requests against which the
 * failures of its fingerprint are weighed, so that refusing an attack does not
 * dilute its failure rate (the refusals would stop at once), and that refusals
 * are not themselves counted as failures (they would never stop). */
void bg_report_response(struct bg_engine *eng, const struct bg_report *rep, uint64_t mono_now);
/* Fingerprints only: touches no counter and computes no score. Both strings
 * are left empty when the TLS fields do not allow a fingerprint. */
void bg_fingerprint(struct bg_engine *eng, const struct bg_request *req,
                    char fp[BG_FP_MAX + 1], char ja3[BG_FP_HEX_LEN + 1]);

/* Token issuing. Both touch no counter. A challenge is left empty when there
 * is no fingerprint to bind it to, or no secret; otherwise its difficulty is
 * returned: pow_bits, raised towards pow_bits_max while signal 1 points at
 * the fingerprint, i.e. while a token is worth an exemption.
 * bg_issue_token() returns NULL and the token, or the reason for the refusal. */
unsigned bg_get_challenge(struct bg_engine *eng, const struct bg_request *req,
                          char challenge[BG_MAX_CHALLENGE + 1], uint64_t mono_now, uint64_t wall_now);
const char *bg_issue_token(struct bg_engine *eng, const struct bg_request *req,
                           char token[BG_MAX_TOKEN + 1], uint64_t wall_now);

/* Keyed hash (SipHash-2-4) used by the tables. */
uint64_t bg_siphash(const uint8_t key[16], const void *data, size_t len);

/* ------------------------------------------------------------------ */
/* Replay of recorded requests (see replay.c for the event format)    */
/* ------------------------------------------------------------------ */
#define BG_REPLAY_MAX_THRESHOLDS 4
#define BG_REPLAY_REASONS        7   /* the six signals, then "-" (no signal) */

struct bg_replay_opts {
	unsigned thresholds[BG_REPLAY_MAX_THRESHOLDS]; /* score thresholds to report on */
	unsigned nthresholds;
	unsigned top;                /* entries listed per category */
	bool     verbose;            /* one line per event, before the report */
};

struct bg_replay_level {
	unsigned threshold;
	uint64_t hits;               /* requests scored at or above the threshold */
	uint64_t hits_ok;            /* ... whose own response was a success */
	double   first_ts;
	uint64_t by_reason[BG_REPLAY_REASONS];
	uint64_t n_fp, n_src, n_key_a, n_key_b; /* distinct values among the hits */
	uint64_t src_ok, key_a_ok;   /* ... that also have a success somewhere in the file */
};

struct bg_replay_result {
	uint64_t events, skipped, out_of_order;
	uint64_t failures, successes, denied;
	uint64_t token_valid, token_invalid, token_absent;
	double   first_ts, last_ts;
	unsigned nlevels;
	struct bg_replay_level lv[BG_REPLAY_MAX_THRESHOLDS];
};

/* Replays the events read from <in> with configuration <cfg> and writes the
 * report to <out> (NULL: no report). Returns 0, or -1 on a read error, an
 * invalid option or a lack of memory. Skipped lines are counted in <res>. */
int bg_replay(const struct bg_config *cfg, FILE *in, FILE *out,
              const struct bg_replay_opts *opts, struct bg_replay_result *res);

/* ------------------------------------------------------------------ */
/* SPOP protocol: handling of one complete frame                      */
/* ------------------------------------------------------------------ */
struct bg_conn_state {
	bool     hello_done;
	uint32_t max_frame_size;
};

struct bg_proto_stats {
	uint64_t frames, notifies, hellos, disconnects, proto_errors;
};
extern struct bg_proto_stats bg_proto_stats;
extern int bg_debug;

void bg_conn_state_init(struct bg_conn_state *st);
/* Handles one frame (without its 4 length bytes) and writes the reply, length
 * prefix included, into out (outcap >= BG_MAX_REPLY).
 * Returns: 0 = continue; 1 = send the reply then close; -1 = close. */
int bg_proto_handle(struct bg_engine *eng, struct bg_conn_state *st,
                    char *frame, size_t len, char *out, size_t outcap, size_t *outlen,
                    uint64_t mono_now, uint64_t wall_now);

#endif /* BG_H */
