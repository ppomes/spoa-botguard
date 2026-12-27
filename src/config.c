/*
 * spoa-botguard - configuration: default values and "key = value" file.
 * License: GPL v2 or later (see bg.h).
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg.h"

/* ------------------------------------------------------------------ */
/* DEFAULT SCORE WEIGHTS AND THRESHOLDS - everything is here.         */
/* Each signal is worth 0 below its "min" threshold, its full weight  */
/* from "full" upwards, and a linear share in between. The score is   */
/* the sum, capped at 100.                                            */
/* ------------------------------------------------------------------ */
void bg_config_defaults(struct bg_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->window_secs      = 300;

	cfg->w_fp_spread      = 80;  /* main signal: can reach the 80 threshold on its own */
	cfg->fp_ips_min       = 8;
	cfg->fp_ips_full      = 40;
	cfg->fp_fail_pct_min  = 50;
	cfg->fp_spread_exempt = 1;

	cfg->w_ua_incoherent  = 30;

	cfg->w_no_token       = 0;   /* observe only: the token is verified but carries no weight */

	cfg->w_key_a_fail     = 40;
	cfg->key_a_fail_min   = 5;
	cfg->key_a_fail_full  = 20;

	cfg->w_key_b_rate     = 80;
	cfg->key_b_rate_min   = 5;
	cfg->key_b_rate_full  = 20;
	cfg->token_rate_max   = 60;
	cfg->token_ips_max    = 4;
	cfg->w_token_worn     = 0;       /* observe only: a worn token just stops exempting */
	cfg->pow_bits_max     = 20;      /* about a million digests: seconds in a browser */
	cfg->pow_bits         = 14;      /* about 16,000 digests: tens of milliseconds in a browser */
	cfg->challenge_ttl    = 120;
	cfg->token_ttl        = 7 * 86400;
}

struct cfg_uint {
	const char *name;
	size_t      off;
	unsigned    min, max;
};

#define CFG_U(field, lo, hi) { #field, offsetof(struct bg_config, field), lo, hi }
static const struct cfg_uint cfg_uints[] = {
	CFG_U(window_secs, BG_SLOTS, 86400),
	CFG_U(w_fp_spread, 0, 100),
	CFG_U(fp_ips_min, 1, 100000),
	CFG_U(fp_ips_full, 1, 100000),
	CFG_U(fp_fail_pct_min, 0, 100),
	CFG_U(fp_spread_exempt, 0, 1),
	CFG_U(w_ua_incoherent, 0, 100),
	CFG_U(w_no_token, 0, 100),
	CFG_U(token_rate_max, 0, 1000000),
	CFG_U(token_ips_max, 0, 3000),      /* the estimate of addresses saturates near 3200 */
	CFG_U(w_token_worn, 0, 100),
	CFG_U(pow_bits, 0, 32),
	CFG_U(pow_bits_max, 0, 32),
	CFG_U(challenge_ttl, 10, 3600),
	CFG_U(token_ttl, 60, 90 * 86400),
	CFG_U(w_key_a_fail, 0, 100),
	CFG_U(key_a_fail_min, 1, 1000000),
	CFG_U(key_a_fail_full, 1, 1000000),
	CFG_U(w_key_b_rate, 0, 100),
	CFG_U(key_b_rate_min, 1, 1000000),
	CFG_U(key_b_rate_full, 1, 1000000),
};

int bg_config_set(struct bg_config *cfg, const char *key, const char *val)
{
	if (strcmp(key, "token_secret") == 0) {
		size_t n = strlen(val);
		if (n >= sizeof(cfg->token_secret))
			return -1;
		memcpy(cfg->token_secret, val, n + 1);
		cfg->token_secret_len = n;
		return 0;
	}
	for (size_t i = 0; i < sizeof(cfg_uints) / sizeof(cfg_uints[0]); i++) {
		const struct cfg_uint *u = &cfg_uints[i];
		char *end;
		unsigned long v;

		if (strcmp(key, u->name) != 0)
			continue;
		if (!isdigit((unsigned char)val[0]))
			return -1;
		errno = 0;
		v = strtoul(val, &end, 10);
		if (errno || *end != '\0' || v < u->min || v > u->max)
			return -1;
		*(unsigned *)((char *)cfg + u->off) = (unsigned)v;
		return 0;
	}
	return -1;
}

static char *trim(char *s)
{
	char *e;

	while (isspace((unsigned char)*s))
		s++;
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = '\0';
	return s;
}

int bg_config_load(struct bg_config *cfg, const char *path, char *err, size_t errlen)
{
	struct bg_config tmp;
	char line[512];
	FILE *f;
	int lineno = 0;

	bg_config_defaults(&tmp);
	f = fopen(path, "r");
	if (!f) {
		snprintf(err, errlen, "%s: %s", path, strerror(errno));
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		char *key, *val, *eq;

		lineno++;
		if (!strchr(line, '\n') && !feof(f)) {
			snprintf(err, errlen, "%s:%d: line too long", path, lineno);
			fclose(f);
			return -1;
		}
		key = trim(line);
		if (*key == '\0' || *key == '#')
			continue;
		eq = strchr(key, '=');
		if (!eq) {
			snprintf(err, errlen, "%s:%d: '=' expected", path, lineno);
			fclose(f);
			return -1;
		}
		*eq = '\0';
		val = trim(eq + 1);
		key = trim(key);
		if (bg_config_set(&tmp, key, val) != 0) {
			snprintf(err, errlen, "%s:%d: unknown key or invalid value (%s)",
			         path, lineno, key);
			fclose(f);
			return -1;
		}
	}
	if (ferror(f)) { /* fgets() returns NULL on a read error as well as at end of file */
		snprintf(err, errlen, "%s: %s", path, strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);
	if (tmp.fp_ips_full < tmp.fp_ips_min || tmp.key_a_fail_full < tmp.key_a_fail_min ||
	    tmp.key_b_rate_full < tmp.key_b_rate_min) {
		snprintf(err, errlen, "%s: a *_full threshold is lower than its *_min", path);
		return -1;
	}
	*cfg = tmp;
	return 0;
}
