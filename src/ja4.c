/*
 * spoa-botguard - JA4-style fingerprint (TLS client part), computed from the
 * fields that HAProxy is able to expose.
 * License of this file: GPL v2 or later (see bg.h).
 *
 * Written from the public specification technical_details/JA4.md of the
 * https://github.com/FoxIO-LLC/ja4 repository (commit 97a6b51), without reusing
 * any code. The "JA4: TLS Client Fingerprinting" method is published there
 * under the 3-clause BSD license (file LICENSE-JA4, Copyright FoxIO); the other
 * JA4+ methods (JA4S, JA4H, JA4X, JA4T...) are under the non-commercial "FoxIO
 * License 1.1" and are not implemented here.
 *
 * Format: a_b_c
 *   a = t | version (2) | d/i (SNI) | cipher count (2) | extension count (2) | ALPN (2)
 *   b = 12 hex digits of the SHA-256 of the sorted ciphers ("002f,0035,...")
 *   c = 12 hex digits of the SHA-256 of the sorted extensions, without 0000
 *       (SNI) and 0010 (ALPN), followed by "_" and the signature algorithms in
 *       the order received.
 *
 * WARNING - with HAProxy 2.8 the result is NOT an exact JA4 (see README):
 *   - the signature algorithms are not exposed: c only covers the extensions
 *     (as if the client advertised none);
 *   - the content of supported_versions is not exposed: the version is the
 *     negotiated one when extension 43 is present;
 *   - the first ALPN offered is not exposed: the negotiated ALPN is used.
 * Hence the name "ja4ns" (JA4 "no sigalgs") in the variables and in the log.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "bg.h"

#define MAX_VALUES 256 /* ciphers or extensions per ClientHello; beyond that: no fingerprint */

static bool is_grease(unsigned v)
{
	return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

/* Decodes "n-n-n" (decimal numbers <= 65535), dropping GREASE values.
 * Returns the number of values, or -1 if the list is invalid or too long. */
static int parse_list(struct bg_str s, uint16_t *out)
{
	int n = 0;
	unsigned v = 0;
	bool in_num = false;

	if (s.len > BG_MAX_TLS_FIELD)
		return -1;
	for (size_t i = 0; i <= s.len; i++) {
		char c = i < s.len ? s.p[i] : '-';

		if (c >= '0' && c <= '9') {
			v = v * 10 + (unsigned)(c - '0');
			if (v > 0xffff)
				return -1;
			in_num = true;
		} else if (c == '-' && in_num) {
			if (!is_grease(v)) {
				if (n == MAX_VALUES)
					return -1;
				out[n++] = (uint16_t)v;
			}
			v = 0;
			in_num = false;
		} else if (i == s.len && s.len == 0) {
			break; /* empty list */
		} else {
			return -1;
		}
	}
	return n;
}

static int cmp_u16(const void *a, const void *b)
{
	return (int)*(const uint16_t *)a - (int)*(const uint16_t *)b;
}

static const char *version_code(unsigned v)
{
	switch (v) {
	case 0x0304: return "13";
	case 0x0303: return "12";
	case 0x0302: return "11";
	case 0x0301: return "10";
	case 0x0300: return "s3";
	case 0x0002: return "s2";
	default:     return "00";
	}
}

static unsigned proto_to_version(struct bg_str p)
{
	static const struct { const char *name; unsigned v; } map[] = {
		{ "TLSv1.3", 0x0304 }, { "TLSv1.2", 0x0303 }, { "TLSv1.1", 0x0302 },
		{ "TLSv1", 0x0301 }, { "SSLv3", 0x0300 },
	};

	for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
		if (p.len == strlen(map[i].name) && memcmp(p.p, map[i].name, p.len) == 0)
			return map[i].v;
	return 0;
}

static bool is_alnum(unsigned char c)
{
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static void alpn_code(struct bg_str alpn, char out[2])
{
	static const char hex[] = "0123456789abcdef";
	unsigned char first, last;

	if (alpn.len == 0) {
		out[0] = out[1] = '0';
		return;
	}
	first = (unsigned char)alpn.p[0];
	last = (unsigned char)alpn.p[alpn.len - 1];
	if (is_alnum(first) && is_alnum(last)) {
		out[0] = (char)first;
		out[1] = (char)last;
	} else {
		out[0] = hex[first >> 4];
		out[1] = hex[last & 15];
	}
}

/* SHA-256, truncated to 12 hex digits, of "xxxx,xxxx,...[_yyyy,yyyy,...]". */
static int hash_lists(struct bg_md *md, const uint16_t *a, int na, const uint16_t *b, int nb,
                      char out[13])
{
	static const char hex[] = "0123456789abcdef";
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int dlen = 0;
	EVP_MD_CTX *ctx = bg_md_ctx(md);
	char item[6];

	if (na == 0) {
		memcpy(out, "000000000000", 13);
		return 0;
	}
	if (EVP_DigestInit_ex(ctx, bg_md_sha256(md), NULL) != 1)
		return -1;
	for (int pass = 0; pass < 2; pass++) {
		const uint16_t *l = pass ? b : a;
		int n = pass ? nb : na;

		for (int i = 0; i < n; i++) {
			snprintf(item, sizeof(item), "%c%04x", i ? ',' : '_', l[i]);
			/* no separator at the start of the first list */
			if (EVP_DigestUpdate(ctx, item + (pass == 0 && i == 0), (size_t)(5 - (pass == 0 && i == 0))) != 1)
				return -1;
		}
	}
	if (EVP_DigestFinal_ex(ctx, digest, &dlen) != 1 || dlen != 32)
		return -1;
	for (int i = 0; i < 6; i++) {
		out[2 * i] = hex[digest[i] >> 4];
		out[2 * i + 1] = hex[digest[i] & 15];
	}
	out[12] = '\0';
	return 0;
}

int bg_ja4(struct bg_md *md, const struct bg_ja4_in *in, char out[BG_FP_MAX + 1])
{
	uint16_t ciphers[MAX_VALUES], exts[MAX_VALUES], sig[MAX_VALUES], vers[MAX_VALUES];
	int nc, ne, ns = 0, nv = 0, ne_hash = 0;
	bool sni = false, has_sv_ext = false;
	unsigned version;
	char b[13], c[13], al[2];

	out[0] = '\0';
	if (in->hello_ver < 0 || in->hello_ver > 0xffff)
		return -1;
	nc = parse_list(in->ciphers, ciphers);
	ne = parse_list(in->exts, exts);
	if (in->has_sigalgs)
		ns = parse_list(in->sigalgs, sig);
	if (in->has_versions)
		nv = parse_list(in->versions, vers);
	if (nc < 0 || ne < 0 || ns < 0 || nv < 0)
		return -1;

	for (int i = 0; i < ne; i++) {
		if (exts[i] == 0x0000)
			sni = true;
		else if (exts[i] == 0x002b)
			has_sv_ext = true;
	}

	/* version: the highest one in supported_versions if the extension exists */
	version = (unsigned)in->hello_ver;
	if (has_sv_ext) {
		if (nv > 0) {
			version = 0;
			for (int i = 0; i < nv; i++)
				if (vers[i] > version)
					version = vers[i];
		} else if (in->neg_proto.len) {
			version = proto_to_version(in->neg_proto); /* approximation */
		}
	}

	qsort(ciphers, (size_t)nc, sizeof(uint16_t), cmp_u16);
	/* sorted extensions, without SNI and ALPN (already in part a) */
	for (int i = 0; i < ne; i++)
		if (exts[i] != 0x0000 && exts[i] != 0x0010)
			exts[ne_hash++] = exts[i];
	qsort(exts, (size_t)ne_hash, sizeof(uint16_t), cmp_u16);

	if (hash_lists(md, ciphers, nc, NULL, 0, b) != 0 ||
	    hash_lists(md, exts, ne_hash, sig, ns, c) != 0)
		return -1;
	alpn_code(in->alpn, al);
	snprintf(out, BG_FP_MAX + 1, "t%s%c%02d%02d%c%c_%s_%s", version_code(version),
	         sni ? 'd' : 'i', nc > 99 ? 99 : nc, ne > 99 ? 99 : ne, al[0], al[1], b, c);
	return 0;
}
