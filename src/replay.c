/*
 * spoa-botguard - replay of recorded requests through the scoring engine.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 *
 * Reads one event per line, feeds each of them to the same engine as the
 * agent, with the clock of the events instead of the clock of the machine, and
 * reports what a score threshold would have caught - and which of the caught
 * clients also succeeded, the candidates for a false positive.
 *
 * This is an offline tool: unlike the agent it allocates as it goes, one entry
 * per distinct fingerprint, address and key found in the file.
 *
 * Event format: space-separated key=value pairs, in any order. A value may be
 * enclosed in double quotes, in which case \" and \\ are understood. Empty
 * lines and lines starting with '#' are ignored.
 *
 *   ts        Unix time of the request, decimals allowed (required)
 *   src       client address, IPv4 or IPv6
 *   fp        counting fingerprint, as logged from bg.fp
 *   status    HTTP status of the response
 *   outcome   what the application said of the action: "ok", "failed", or
 *             anything else for "neither"; decides instead of the status.
 *             "denied": HAProxy refused the request
 *             With neither status nor outcome, no response is reported
 *   key_a     targeted account, key_b: targeted resource
 *   ua        User-Agent, http_ver ("1.1", "2.0"), alpn ("h2", "http/1.1")
 *   token     challenge token, verified against the time of its event; an
 *             event without one is scored as a request without a valid token
 *   token_required  0: no token is expected from this request (default: 1)
 */
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg.h"

/* ------------------------------------------------------------------ */
/* String -> counters map (open addressing, grows by doubling)        */
/* ------------------------------------------------------------------ */
struct rentry {
	char    *key;                              /* NULL = free slot */
	uint64_t hits[BG_REPLAY_MAX_THRESHOLDS];   /* requests at or above each threshold */
	uint64_t ok;                               /* successful responses */
};

struct rmap {
	struct rentry *tab;
	size_t         cap, used;                  /* cap is 0 or a power of 2 */
};

static uint64_t fnv1a(const char *s, size_t len)
{
	uint64_t h = 1469598103934665603ULL;

	for (size_t i = 0; i < len; i++) {
		h ^= (unsigned char)s[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static struct rentry *rmap_slot(struct rentry *tab, size_t cap, const char *key, size_t len)
{
	size_t i = (size_t)fnv1a(key, len) & (cap - 1);

	while (tab[i].key && (strlen(tab[i].key) != len || memcmp(tab[i].key, key, len) != 0))
		i = (i + 1) & (cap - 1);
	return &tab[i];
}

/* Returns the entry of <key>, created if needed; NULL if out of memory. */
static struct rentry *rmap_get(struct rmap *m, const char *key, size_t len)
{
	struct rentry *e;

	if (m->used * 2 >= m->cap) {
		size_t ncap = m->cap ? m->cap * 2 : 256;
		struct rentry *ntab = calloc(ncap, sizeof(*ntab));

		if (!ntab)
			return NULL;
		for (size_t i = 0; i < m->cap; i++)
			if (m->tab[i].key)
				*rmap_slot(ntab, ncap, m->tab[i].key, strlen(m->tab[i].key)) = m->tab[i];
		free(m->tab);
		m->tab = ntab;
		m->cap = ncap;
	}
	e = rmap_slot(m->tab, m->cap, key, len);
	if (!e->key) {
		e->key = malloc(len + 1);
		if (!e->key)
			return NULL;
		memcpy(e->key, key, len);
		e->key[len] = '\0';
		m->used++;
	}
	return e;
}

static void rmap_free(struct rmap *m)
{
	for (size_t i = 0; i < m->cap; i++)
		free(m->tab[i].key);
	free(m->tab);
	memset(m, 0, sizeof(*m));
}

/* ------------------------------------------------------------------ */
/* One line of the event file                                         */
/* ------------------------------------------------------------------ */
struct event {
	double        ts;
	bool          has_ts, has_status;
	int64_t       status;
	uint8_t       src[16];
	unsigned      src_len;
	char          src_txt[INET6_ADDRSTRLEN];
	struct bg_str fp, key_a, key_b, ua, http_ver, alpn, token, outcome;
	bool          token_optional;
};

/* Splits <line> in place into key=value pairs. Returns NULL if the line is a
 * valid event, otherwise a static description of what is wrong with it. */
static const char *parse_event(char *line, struct event *ev)
{
	char *p = line;

	memset(ev, 0, sizeof(*ev));
	for (;;) {
		char *key, *val, *w, *endp;
		size_t vlen;

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '\0')
			break;
		key = p;
		while (*p && *p != '=' && *p != ' ' && *p != '\t')
			p++;
		if (*p != '=')
			return "a field has no '='";
		*p++ = '\0';
		if (*p == '"') {
			val = w = ++p;
			while (*p && *p != '"') {
				if (*p == '\\' && (p[1] == '"' || p[1] == '\\'))
					p++;
				*w++ = *p++;
			}
			if (*p != '"')
				return "a quoted value is not closed";
			p++;
			if (*p && *p != ' ' && *p != '\t')
				return "a quoted value is followed by text";
			vlen = (size_t)(w - val);
		} else {
			val = p;
			while (*p && *p != ' ' && *p != '\t')
				p++;
			vlen = (size_t)(p - val);
		}
		if (*p)
			p++;
		val[vlen] = '\0';

		if (strcmp(key, "ts") == 0) {
			errno = 0;
			ev->ts = strtod(val, &endp);
			if (errno || endp == val || *endp || !isfinite(ev->ts) || ev->ts < 0 || ev->ts > 1e12)
				return "ts is not a Unix time";
			ev->has_ts = true;
		} else if (strcmp(key, "status") == 0) {
			long long st;

			if (vlen == 0)
				continue;
			errno = 0;
			st = strtoll(val, &endp, 10);
			if (errno || endp == val || *endp || st < 0 || st > 999)
				return "status is not an HTTP status";
			ev->status = st;
			ev->has_status = true;
		} else if (strcmp(key, "src") == 0) {
			if (vlen == 0)
				continue;
			if (inet_pton(AF_INET, val, ev->src) == 1)
				ev->src_len = 4;
			else if (inet_pton(AF_INET6, val, ev->src) == 1)
				ev->src_len = 16;
			else
				return "src is not an address";
			/* canonical text form: one address, one entry */
			inet_ntop(ev->src_len == 4 ? AF_INET : AF_INET6, ev->src, ev->src_txt, sizeof(ev->src_txt));
		} else if (strcmp(key, "fp") == 0) {
			if (vlen > BG_FP_MAX)
				return "fp is too long";
			ev->fp = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "key_a") == 0) {
			ev->key_a = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "key_b") == 0) {
			ev->key_b = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "ua") == 0) {
			ev->ua = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "http_ver") == 0) {
			ev->http_ver = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "alpn") == 0) {
			ev->alpn = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "token") == 0) {
			ev->token = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "outcome") == 0) {
			ev->outcome = (struct bg_str){ val, vlen };
		} else if (strcmp(key, "token_required") == 0) {
			if (vlen == 0)
				continue;
			if (strcmp(val, "0") != 0 && strcmp(val, "1") != 0)
				return "token_required is not 0 or 1";
			ev->token_optional = val[0] == '0';
		}
		/* unknown field: ignored, so that an event file may carry more */
	}
	return ev->has_ts ? NULL : "no ts field";
}

/* ------------------------------------------------------------------ */
/* Report                                                             */
/* ------------------------------------------------------------------ */
static const char *const reasons[BG_REPLAY_REASONS] = {
	"fp_spread", "ua_incoherent", "no_token", "token_worn", "key_a_fail", "key_b_rate", "-",
};

/* Prints a value that comes from the event file, i.e. from a client: bytes
 * that a terminal would interpret are written as \xNN. */
static void print_safe(FILE *out, const char *s)
{
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c < 0x20 || c == 0x7f)
			fprintf(out, "\\x%02x", c);
		else
			fputc(c, out);
	}
}

static unsigned sort_level; /* threshold index used by cmp_hits() */

static int cmp_hits(const void *a, const void *b)
{
	const struct rentry *x = *(const struct rentry *const *)a, *y = *(const struct rentry *const *)b;

	if (x->hits[sort_level] != y->hits[sort_level])
		return x->hits[sort_level] < y->hits[sort_level] ? 1 : -1;
	return strcmp(x->key, y->key);
}

/* Prints the entries of <m> caught at threshold <lv>, most often caught
 * first; with <only_ok>, only those that also have a success. Returns -1 if
 * the list could not be built for lack of memory. */
static int print_top(FILE *out, const struct rmap *m, unsigned lv, bool only_ok, unsigned top,
                     const char *title)
{
	const struct rentry **sel;
	size_t n = 0;

	if (!m->used)
		return 0;
	sel = malloc(m->used * sizeof(*sel));
	if (!sel)
		return -1;
	for (size_t i = 0; i < m->cap; i++)
		if (m->tab[i].key && m->tab[i].hits[lv] && (!only_ok || m->tab[i].ok))
			sel[n++] = &m->tab[i];
	if (n) {
		sort_level = lv;
		qsort(sel, n, sizeof(*sel), cmp_hits);
		fprintf(out, "  %s:\n", title);
		for (size_t i = 0; i < n && i < top; i++) {
			if (only_ok)
				fprintf(out, "    %8llu caught, %llu success(es)  ",
				        (unsigned long long)sel[i]->hits[lv], (unsigned long long)sel[i]->ok);
			else
				fprintf(out, "    %8llu  ", (unsigned long long)sel[i]->hits[lv]);
			print_safe(out, sel[i]->key);
			fputc('\n', out);
		}
		if (n > top)
			fprintf(out, "    ... and %zu more\n", n - top);
	}
	free(sel);
	return 0;
}

static void count_level(const struct rmap *m, unsigned lv, uint64_t *n, uint64_t *n_ok)
{
	*n = 0;
	if (n_ok)
		*n_ok = 0;
	for (size_t i = 0; i < m->cap; i++) {
		if (!m->tab[i].key || !m->tab[i].hits[lv])
			continue;
		(*n)++;
		if (n_ok && m->tab[i].ok)
			(*n_ok)++;
	}
}

static int report(FILE *out, const struct bg_config *cfg, const struct bg_replay_opts *o,
                   const struct bg_replay_result *r, const struct rmap *fps, const struct rmap *srcs,
                   const struct rmap *kas, const struct rmap *kbs)
{
	fprintf(out, "replay: %llu events, %llu line(s) skipped, %llu out of order\n",
	        (unsigned long long)r->events, (unsigned long long)r->skipped,
	        (unsigned long long)r->out_of_order);
	if (r->events)
		fprintf(out, "  from ts=%.3f to ts=%.3f (%.0f s), counters over a window of %u s\n",
		        r->first_ts, r->last_ts, r->last_ts - r->first_ts, cfg->window_secs);
	fprintf(out, "  responses: %llu failure(s), %llu success(es), %llu refused by HAProxy\n",
	        (unsigned long long)r->failures, (unsigned long long)r->successes,
	        (unsigned long long)r->denied);
	fprintf(out, "  tokens: %llu valid, %llu not valid, %llu absent\n",
	        (unsigned long long)r->token_valid, (unsigned long long)r->token_invalid,
	        (unsigned long long)r->token_absent);
	fprintf(out, "  seen: %zu fingerprint(s), %zu address(es), %zu key_a, %zu key_b\n",
	        fps->used, srcs->used, kas->used, kbs->used);

	for (unsigned lv = 0; lv < r->nlevels; lv++) {
		const struct bg_replay_level *l = &r->lv[lv];
		bool first = true;

		fprintf(out, "\nscore >= %u: %llu of %llu request(s)", l->threshold,
		        (unsigned long long)l->hits, (unsigned long long)r->events);
		if (!l->hits) {
			fprintf(out, "\n");
			continue;
		}
		fprintf(out, " (%.2f %%), first at ts=%.3f\n", 100.0 * (double)l->hits / (double)r->events, l->first_ts);
		fprintf(out, "  dominant reason:");
		for (unsigned i = 0; i < BG_REPLAY_REASONS; i++) {
			if (!l->by_reason[i])
				continue;
			fprintf(out, "%s %s %llu", first ? "" : ",", reasons[i], (unsigned long long)l->by_reason[i]);
			first = false;
		}
		fprintf(out, "\n  involved: %llu fingerprint(s), %llu address(es), %llu key_a, %llu key_b\n",
		        (unsigned long long)l->n_fp, (unsigned long long)l->n_src,
		        (unsigned long long)l->n_key_a, (unsigned long long)l->n_key_b);
		fprintf(out, "  successful traffic that would have been caught:\n");
		fprintf(out, "    %llu request(s) that themselves succeeded\n", (unsigned long long)l->hits_ok);
		fprintf(out, "    %llu address(es) with a success somewhere in the file\n", (unsigned long long)l->src_ok);
		fprintf(out, "    %llu key_a with a success somewhere in the file\n", (unsigned long long)l->key_a_ok);
		if (print_top(out, fps, lv, false, o->top, "fingerprints caught") != 0 ||
		    print_top(out, srcs, lv, false, o->top, "addresses caught") != 0 ||
		    print_top(out, kas, lv, false, o->top, "key_a caught") != 0 ||
		    print_top(out, kbs, lv, false, o->top, "key_b caught") != 0 ||
		    print_top(out, srcs, lv, true, o->top, "false positive candidates, by address") != 0 ||
		    print_top(out, kas, lv, true, o->top, "false positive candidates, by key_a") != 0)
			return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Replay                                                             */
/* ------------------------------------------------------------------ */
static const uint8_t replay_hash_key[16] = "botguard-replay";

int bg_replay(const struct bg_config *cfg, FILE *in, FILE *out, const struct bg_replay_opts *o,
              struct bg_replay_result *r)
{
	struct rmap fps = { 0 }, srcs = { 0 }, kas = { 0 }, kbs = { 0 };
	struct bg_engine *eng = bg_engine_new(cfg);
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	uint64_t lineno = 0;
	double clock_ts = 0;
	int ret = -1;

	memset(r, 0, sizeof(*r));
	if (!eng || o->nthresholds == 0 || o->nthresholds > BG_REPLAY_MAX_THRESHOLDS)
		goto out;
	/* The agent draws its hash key at random, so that nobody can aim at one
	 * slot of its tables. A replay must give the same report twice for the
	 * same file: the estimate of distinct addresses depends on that key. */
	bg_engine_set_hash_key(eng, replay_hash_key);
	r->nlevels = o->nthresholds;
	for (unsigned i = 0; i < r->nlevels; i++)
		r->lv[i].threshold = o->thresholds[i];

	while ((n = getline(&line, &cap, in)) != -1) {
		struct rentry *efp = NULL, *esrc = NULL, *eka = NULL, *ekb = NULL;
		struct bg_request req;
		struct bg_verdict v;
		struct event ev;
		const char *why;
		unsigned reason = BG_REPLAY_REASONS - 1;
		int outcome;
		uint64_t now;

		lineno++;
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		if ((size_t)n != strlen(line)) {
			why = "the line holds a NUL byte";
			goto skip;
		}
		if (line[strspn(line, " \t")] == '\0' || line[strspn(line, " \t")] == '#')
			continue;
		why = parse_event(line, &ev);
		if (why)
			goto skip;

		/* The clock of the events, never the clock of the machine. Logs
		 * are written when a response ends, so an event may be slightly
		 * older than the previous one: the clock does not go back. */
		if (r->events && ev.ts < clock_ts)
			r->out_of_order++;
		else
			clock_ts = ev.ts;
		if (!r->events)
			r->first_ts = ev.ts;
		r->last_ts = clock_ts;
		r->events++;
		now = (uint64_t)clock_ts;

		memset(&req, 0, sizeof(req));
		memcpy(req.src, ev.src, sizeof(req.src));
		req.src_len = ev.src_len;
		req.fp_given = ev.fp;
		req.key_a = ev.key_a;
		req.key_b = ev.key_b;
		req.ua = ev.ua;
		req.http_ver = ev.http_ver;
		req.alpn = ev.alpn;
		req.token = ev.token;
		req.token_optional = ev.token_optional;
		/* counters follow the clock that never goes back; a token is
		 * checked against the time of its own request */
		bg_check_request(eng, &req, &v, now, (uint64_t)ev.ts);

		if (v.token_ok)
			r->token_valid++;
		else if (ev.token.len)
			r->token_invalid++;
		else
			r->token_absent++;

		/* a response is reported when the event has a status or an outcome */
		outcome = 0;
		if (ev.has_status || ev.outcome.len) {
			struct bg_report rep = { .status = ev.has_status ? ev.status : 0, .src_len = ev.src_len,
			                         .fp = ev.fp, .key_a = ev.key_a, .key_b = ev.key_b,
			                         .outcome = ev.outcome };

			/* in an event file "denied" is the refusal by HAProxy: the
			 * converter writes it from the log, never from the application */
			rep.denied = ev.outcome.len == 6 && memcmp(ev.outcome.p, "denied", 6) == 0;
			memcpy(rep.src, ev.src, sizeof(rep.src));
			bg_report_response(eng, &rep, now);
			outcome = bg_report_outcome(&rep);
			if (rep.denied)
				r->denied++;
			else if (outcome < 0)
				r->failures++;
			else if (outcome > 0)
				r->successes++;
		}

		if ((ev.fp.len && !(efp = rmap_get(&fps, ev.fp.p, ev.fp.len))) ||
		    (ev.src_len && !(esrc = rmap_get(&srcs, ev.src_txt, strlen(ev.src_txt)))) ||
		    (ev.key_a.len && !(eka = rmap_get(&kas, ev.key_a.p, ev.key_a.len))) ||
		    (ev.key_b.len && !(ekb = rmap_get(&kbs, ev.key_b.p, ev.key_b.len))))
			goto out; /* out of memory */
		if (outcome > 0) {
			if (efp) efp->ok++;
			if (esrc) esrc->ok++;
			if (eka) eka->ok++;
			if (ekb) ekb->ok++;
		}
		for (unsigned i = 0; i < BG_REPLAY_REASONS; i++)
			if (strcmp(v.reason, reasons[i]) == 0)
				reason = i;
		for (unsigned i = 0; i < r->nlevels; i++) {
			struct bg_replay_level *l = &r->lv[i];

			if (v.score < l->threshold)
				continue;
			if (!l->hits)
				l->first_ts = ev.ts;
			l->hits++;
			l->by_reason[reason]++;
			if (outcome > 0)
				l->hits_ok++;
			if (efp) efp->hits[i]++;
			if (esrc) esrc->hits[i]++;
			if (eka) eka->hits[i]++;
			if (ekb) ekb->hits[i]++;
		}
		if (o->verbose && out) {
			fprintf(out, "event ts=%.3f src=%s fp=", ev.ts, ev.src_len ? ev.src_txt : "-");
			print_safe(out, v.fp[0] ? v.fp : "-");
			fprintf(out, " score=%u reason=%s fp_rate=%u fp_fails=%u fp_ips=%u key_a_fails=%u key_b_rate=%u\n",
			        v.score, v.reason, v.fp_rate, v.fp_fails, v.fp_ips, v.key_a_fails, v.key_b_rate);
		}
		continue;
skip:
		r->skipped++;
		if (r->skipped <= 5)
			fprintf(stderr, "replay: line %llu skipped: %s\n", (unsigned long long)lineno, why);
	}
	if (ferror(in))
		goto out;

	for (unsigned i = 0; i < r->nlevels; i++) {
		struct bg_replay_level *l = &r->lv[i];

		count_level(&fps, i, &l->n_fp, NULL);
		count_level(&srcs, i, &l->n_src, &l->src_ok);
		count_level(&kas, i, &l->n_key_a, &l->key_a_ok);
		count_level(&kbs, i, &l->n_key_b, NULL);
	}
	if (out && report(out, cfg, o, r, &fps, &srcs, &kas, &kbs) != 0)
		goto out; /* out of memory: an incomplete report is not a report */
	ret = 0;
out:
	free(line);
	rmap_free(&fps);
	rmap_free(&srcs);
	rmap_free(&kas);
	rmap_free(&kbs);
	if (eng)
		bg_engine_free(eng);
	return ret;
}
