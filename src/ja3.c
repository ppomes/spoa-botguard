/*
 * spoa-botguard - JA3 fingerprint and challenge token (digests via OpenSSL EVP).
 * License: GPL v2 or later (see bg.h).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "bg.h"

struct bg_md {
	EVP_MD_CTX *ctx;
	EVP_MD     *md5;
	EVP_MD     *sha256;
};

struct bg_md *bg_md_new(void)
{
	struct bg_md *md = calloc(1, sizeof(*md));

	if (!md)
		return NULL;
	md->ctx = EVP_MD_CTX_new();
	md->md5 = EVP_MD_fetch(NULL, "MD5", NULL);
	md->sha256 = EVP_MD_fetch(NULL, "SHA256", NULL);
	if (!md->ctx || !md->md5 || !md->sha256) {
		bg_md_free(md);
		return NULL;
	}
	return md;
}

void bg_md_free(struct bg_md *md)
{
	if (!md)
		return;
	EVP_MD_CTX_free(md->ctx);
	EVP_MD_free(md->md5);
	EVP_MD_free(md->sha256);
	free(md);
}

EVP_MD_CTX *bg_md_ctx(struct bg_md *md) { return md->ctx; }
const EVP_MD *bg_md_sha256(struct bg_md *md) { return md->sha256; }

static void to_hex(const unsigned char *in, size_t n, char *out)
{
	static const char hex[] = "0123456789abcdef";

	for (size_t i = 0; i < n; i++) {
		out[2 * i]     = hex[in[i] >> 4];
		out[2 * i + 1] = hex[in[i] & 15];
	}
	out[2 * n] = '\0';
}

/* A valid JA3 list: empty, or decimal numbers separated by a single '-'. */
static bool tls_list_valid(struct bg_str s)
{
	bool need_digit = true;

	if (s.len > BG_MAX_TLS_FIELD)
		return false;
	for (size_t i = 0; i < s.len; i++) {
		char c = s.p[i];

		if (c >= '0' && c <= '9')
			need_digit = false;
		else if (c == '-' && !need_digit)
			need_digit = true;
		else
			return false;
	}
	return s.len == 0 || !need_digit;
}

int bg_ja3(struct bg_md *md, int64_t tls_ver, struct bg_str ciphers, struct bg_str exts,
           struct bg_str groups, struct bg_str ecfmt, char out[BG_FP_HEX_LEN + 1])
{
	const struct bg_str *lists[4] = { &ciphers, &exts, &groups, &ecfmt };
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int dlen = 0;
	char ver[24];
	int n;

	out[0] = '\0';
	if (tls_ver < 0 || tls_ver > 0xffff)
		return -1;
	for (int i = 0; i < 4; i++)
		if (!tls_list_valid(*lists[i]))
			return -1;

	n = snprintf(ver, sizeof(ver), "%lld", (long long)tls_ver);
	if (EVP_DigestInit_ex(md->ctx, md->md5, NULL) != 1 ||
	    EVP_DigestUpdate(md->ctx, ver, (size_t)n) != 1)
		return -1;
	for (int i = 0; i < 4; i++) {
		if (EVP_DigestUpdate(md->ctx, ",", 1) != 1)
			return -1;
		if (lists[i]->len && EVP_DigestUpdate(md->ctx, lists[i]->p, lists[i]->len) != 1)
			return -1;
	}
	if (EVP_DigestFinal_ex(md->ctx, digest, &dlen) != 1 || dlen != 16)
		return -1;
	to_hex(digest, 16, out);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Token                                                              */
/* ------------------------------------------------------------------ */

#define TOKEN_LINK_HEX 16
#define TOKEN_SIG_HEX  64

static int token_link(const char *fp, char out[TOKEN_LINK_HEX + 1])
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int dlen = 0;
	char hex[2 * EVP_MAX_MD_SIZE + 1];

	if (EVP_Digest(fp, strlen(fp), digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32)
		return -1;
	to_hex(digest, 32, hex);
	memcpy(out, hex, TOKEN_LINK_HEX);
	out[TOKEN_LINK_HEX] = '\0';
	return 0;
}

static int token_sign(const struct bg_config *cfg, const char *msg, size_t len,
                      char out[TOKEN_SIG_HEX + 1])
{
	unsigned char mac[EVP_MAX_MD_SIZE];
	unsigned int mlen = 0;

	if (!HMAC(EVP_sha256(), cfg->token_secret, (int)cfg->token_secret_len,
	          (const unsigned char *)msg, len, mac, &mlen) || mlen != 32)
		return -1;
	to_hex(mac, 32, out);
	return 0;
}

int bg_token_mint(const struct bg_config *cfg, const char *fp, uint64_t expires,
                  const char *nonce_hex, char *out, size_t outlen)
{
	char link[TOKEN_LINK_HEX + 1], sig[TOKEN_SIG_HEX + 1];
	int n;

	if (cfg->token_secret_len == 0 || strlen(nonce_hex) == 0 || strlen(nonce_hex) > 32)
		return -1;
	for (const char *c = nonce_hex; *c; c++)
		if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f')))
			return -1;
	if (token_link(fp, link) != 0)
		return -1;
	n = snprintf(out, outlen, "v1.%llu.%s.%s", (unsigned long long)expires, nonce_hex, link);
	if (n < 0 || (size_t)n + 1 + TOKEN_SIG_HEX + 1 > outlen)
		return -1;
	if (token_sign(cfg, out, (size_t)n, sig) != 0)
		return -1;
	out[n] = '.';
	memcpy(out + n + 1, sig, TOKEN_SIG_HEX + 1);
	return n + 1 + TOKEN_SIG_HEX;
}

bool bg_token_verify(const struct bg_config *cfg, struct bg_str token,
                     const char *fp, uint64_t wall_now)
{
	return bg_token_check(cfg, token, fp, wall_now, NULL);
}

bool bg_token_check(const struct bg_config *cfg, struct bg_str token,
                    const char *fp, uint64_t wall_now, struct bg_str *nonce)
{
	char sig[TOKEN_SIG_HEX + 1], link[TOKEN_LINK_HEX + 1];
	size_t dots[4], ndots = 0, body_len;
	uint64_t exp = 0;

	if (cfg->token_secret_len == 0 || fp[0] == '\0')
		return false;
	if (token.len < 8 || token.len > BG_MAX_TOKEN)
		return false;
	for (size_t i = 0; i < token.len; i++) {
		if (token.p[i] == '.') {
			if (ndots == 4)
				return false;
			dots[ndots++] = i;
		}
	}
	if (ndots != 4 || dots[0] != 2 || token.p[0] != 'v' || token.p[1] != '1')
		return false;

	/* signature first, in constant time: nothing else is parsed before that */
	body_len = dots[3];
	if (token.len - body_len - 1 != TOKEN_SIG_HEX)
		return false;
	if (token_sign(cfg, token.p, body_len, sig) != 0)
		return false;
	if (CRYPTO_memcmp(sig, token.p + body_len + 1, TOKEN_SIG_HEX) != 0)
		return false;

	/* expiry */
	if (dots[1] - dots[0] - 1 == 0 || dots[1] - dots[0] - 1 > 12)
		return false;
	for (size_t i = dots[0] + 1; i < dots[1]; i++) {
		if (token.p[i] < '0' || token.p[i] > '9')
			return false;
		exp = exp * 10 + (uint64_t)(token.p[i] - '0');
	}
	if (exp <= wall_now)
		return false;

	/* link to the client's TLS fingerprint */
	if (dots[3] - dots[2] - 1 != TOKEN_LINK_HEX || token_link(fp, link) != 0)
		return false;
	if (CRYPTO_memcmp(link, token.p + dots[2] + 1, TOKEN_LINK_HEX) != 0)
		return false;
	if (nonce)
		*nonce = (struct bg_str){ token.p + dots[1] + 1, dots[2] - dots[1] - 1 };
	return true;
}

/* ------------------------------------------------------------------ */
/* Challenge (proof of work)                                          */
/* ------------------------------------------------------------------ */
#define CHALLENGE_NONCE_HEX 16

int bg_challenge_make(const struct bg_config *cfg, const char *fp, uint64_t wall_now,
                      unsigned bits, const unsigned char nonce[8], char *out, size_t outlen)
{
	char link[TOKEN_LINK_HEX + 1], sig[TOKEN_SIG_HEX + 1], nonce_hex[CHALLENGE_NONCE_HEX + 1];
	int n;

	if (cfg->token_secret_len == 0 || fp[0] == '\0' || bits > 32 || token_link(fp, link) != 0)
		return -1;
	to_hex(nonce, 8, nonce_hex);
	n = snprintf(out, outlen, "c1.%llu.%s.%u.%s", (unsigned long long)(wall_now + cfg->challenge_ttl),
	             nonce_hex, bits, link);
	if (n < 0 || (size_t)n + 1 + TOKEN_SIG_HEX + 1 > outlen)
		return -1;
	if (token_sign(cfg, out, (size_t)n, sig) != 0)
		return -1;
	out[n] = '.';
	memcpy(out + n + 1, sig, TOKEN_SIG_HEX + 1);
	return n + 1 + TOKEN_SIG_HEX;
}

/* Decimal field [b, e) of at most <maxlen> digits; false if it is not one. */
static bool field_uint(const char *p, size_t b, size_t e, size_t maxlen, uint64_t *out)
{
	uint64_t v = 0;

	if (e <= b || e - b > maxlen)
		return false;
	for (size_t i = b; i < e; i++) {
		if (p[i] < '0' || p[i] > '9')
			return false;
		v = v * 10 + (uint64_t)(p[i] - '0');
	}
	*out = v;
	return true;
}

const char *bg_challenge_redeem(const struct bg_config *cfg, struct bg_str challenge,
                                struct bg_str solution, const char *fp, uint64_t wall_now,
                                char *out, size_t outlen)
{
	char sig[TOKEN_SIG_HEX + 1], link[TOKEN_LINK_HEX + 1], nonce_hex[CHALLENGE_NONCE_HEX + 1];
	char work[BG_MAX_CHALLENGE + 1 + BG_MAX_SOLUTION];
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int dlen = 0;
	size_t dots[5], ndots = 0, body_len;
	uint64_t exp = 0, bits = 0;

	if (cfg->token_secret_len == 0)
		return "no_secret";
	if (fp[0] == '\0')
		return "no_fingerprint";
	if (challenge.len < 8 || challenge.len > BG_MAX_CHALLENGE)
		return "bad_challenge";
	for (size_t i = 0; i < challenge.len; i++) {
		if (challenge.p[i] == '.') {
			if (ndots == 5)
				return "bad_challenge";
			dots[ndots++] = i;
		}
	}
	if (ndots != 5 || dots[0] != 2 || challenge.p[0] != 'c' || challenge.p[1] != '1')
		return "bad_challenge";

	/* signature first, in constant time: nothing else is parsed before that */
	body_len = dots[4];
	if (challenge.len - body_len - 1 != TOKEN_SIG_HEX ||
	    token_sign(cfg, challenge.p, body_len, sig) != 0 ||
	    CRYPTO_memcmp(sig, challenge.p + body_len + 1, TOKEN_SIG_HEX) != 0)
		return "bad_challenge";

	if (!field_uint(challenge.p, dots[0] + 1, dots[1], 12, &exp) ||
	    dots[2] - dots[1] - 1 != CHALLENGE_NONCE_HEX ||
	    !field_uint(challenge.p, dots[2] + 1, dots[3], 2, &bits) || bits > 32)
		return "bad_challenge";
	if (exp <= wall_now)
		return "expired";
	if (dots[4] - dots[3] - 1 != TOKEN_LINK_HEX || token_link(fp, link) != 0 ||
	    CRYPTO_memcmp(link, challenge.p + dots[3] + 1, TOKEN_LINK_HEX) != 0)
		return "other_client";

	/* the work: SHA-256("<challenge>.<solution>") starts with <bits> zero bits */
	if (solution.len == 0 || solution.len > BG_MAX_SOLUTION)
		return "bad_solution";
	for (size_t i = 0; i < solution.len; i++)
		if (!((solution.p[i] >= '0' && solution.p[i] <= '9') ||
		      (solution.p[i] >= 'a' && solution.p[i] <= 'z')))
			return "bad_solution";
	memcpy(work, challenge.p, challenge.len);
	work[challenge.len] = '.';
	memcpy(work + challenge.len + 1, solution.p, solution.len);
	if (EVP_Digest(work, challenge.len + 1 + solution.len, digest, &dlen, EVP_sha256(), NULL) != 1 ||
	    dlen != 32)
		return "internal";
	for (unsigned i = 0; i < bits; i++)
		if (digest[i / 8] & (0x80u >> (i % 8)))
			return "bad_solution";

	memcpy(nonce_hex, challenge.p + dots[1] + 1, CHALLENGE_NONCE_HEX);
	nonce_hex[CHALLENGE_NONCE_HEX] = '\0';
	if (bg_token_mint(cfg, fp, wall_now + cfg->token_ttl, nonce_hex, out, outlen) < 0)
		return "bad_challenge"; /* a signed nonce that is not hexadecimal: not one of ours */
	return NULL;
}
