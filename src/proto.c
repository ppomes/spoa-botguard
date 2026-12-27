/*
 * spoa-botguard - SPOP protocol: decoding of a HAProxy frame, agent reply.
 *
 * The handling of HELLO / NOTIFY / DISCONNECT frames and the building of
 * AGENT-HELLO / ACK / AGENT-DISCONNECT frames are adapted from HAProxy's
 * example agent (spoa.c, https://github.com/haproxy/spoa-example, commit 0515f73):
 *   Copyright 2016 HAProxy Technologies, Christopher Faulet <cfaulet@haproxy.com>
 *   GPL v2 or later.
 * Differences: no libevent and no threads, no asynchronous mode and no
 * fragmentation, lengths checked before every read, key names compared on
 * their exact length.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "bg.h"
#include "spop/spop_functions.h"

#define SPOP_VERSION "2.0"

struct bg_proto_stats bg_proto_stats;
int bg_debug;

void bg_conn_state_init(struct bg_conn_state *st)
{
	st->hello_done = false;
	st->max_frame_size = BG_MAX_FRAME;
}

static bool name_is(const char *str, uint64_t sz, const char *lit)
{
	return sz == strlen(lit) && memcmp(str, lit, sz) == 0;
}

/* ------------------------------------------------------------------ */
/* Building the replies                                               */
/* ------------------------------------------------------------------ */
struct wbuf {
	char *p, *end;
	bool  err;
};

static void w_byte(struct wbuf *w, unsigned char b)
{
	if (w->p >= w->end)
		w->err = true;
	else
		*w->p++ = (char)b;
}

static void w_varint(struct wbuf *w, uint64_t v)
{
	if (encode_varint(v, &w->p, w->end) == -1)
		w->err = true;
}

static void w_buf(struct wbuf *w, const char *s, size_t len)
{
	if (spoe_encode_buffer(s, len, &w->p, w->end) == -1)
		w->err = true;
}

static void w_header(struct wbuf *w, unsigned char type, uint64_t stream_id, uint64_t frame_id)
{
	uint32_t flags = htonl(SPOE_FRM_FL_FIN);

	w_byte(w, type);
	if (w->end - w->p < 4) {
		w->err = true;
		return;
	}
	memcpy(w->p, &flags, 4);
	w->p += 4;
	w_varint(w, stream_id);
	w_varint(w, frame_id);
}

/* SET-VAR action: with "option var-prefix bg", variable <name> is visible in
 * HAProxy as txn.bg.<name>, or sess.bg.<name> for the session scope. */
static void w_setvar(struct wbuf *w, unsigned scope, const char *name)
{
	w_byte(w, SPOE_ACT_T_SET_VAR);
	w_byte(w, 3); /* number of arguments: scope, name, value */
	w_byte(w, (unsigned char)scope);
	w_buf(w, name, strlen(name));
}

static void w_setvar_scoped_str(struct wbuf *w, unsigned scope, const char *name, const char *val)
{
	w_setvar(w, scope, name);
	w_byte(w, SPOE_DATA_T_STR);
	w_buf(w, val, strlen(val));
}

static void w_setvar_str(struct wbuf *w, const char *name, const char *val)
{
	w_setvar_scoped_str(w, SPOE_SCOPE_TXN, name, val);
}

static void w_setvar_u32(struct wbuf *w, const char *name, uint32_t val)
{
	w_setvar(w, SPOE_SCOPE_TXN, name);
	w_byte(w, SPOE_DATA_T_UINT32);
	w_varint(w, val);
}

static void w_setvar_bool(struct wbuf *w, const char *name, bool val)
{
	w_setvar(w, SPOE_SCOPE_TXN, name);
	w_byte(w, SPOE_DATA_T_BOOL | (val ? SPOE_DATA_FL_TRUE : SPOE_DATA_FL_FALSE));
}

/* Writes what <call> writes if it fits, and nothing of it otherwise. */
#define W_IF_ROOM(w, call) do {            \
		struct wbuf saved_ = *(w);  \
		call;                       \
		if ((w)->err)               \
			*(w) = saved_;      \
	} while (0)

/* Writes the length prefix and returns the total size; -1 on overflow. */
static int w_finish(struct wbuf *w, char *out, size_t *outlen)
{
	uint32_t n;

	if (w->err)
		return -1;
	n = htonl((uint32_t)(w->p - (out + 4)));
	memcpy(out, &n, 4);
	*outlen = (size_t)(w->p - out);
	return 0;
}

static int reply_disconnect(char *out, size_t outcap, size_t *outlen, unsigned status, const char *msg)
{
	struct wbuf w = { out + 4, out + outcap, false };

	w_header(&w, SPOE_FRM_T_AGENT_DISCON, 0, 0);
	w_buf(&w, "status-code", 11);
	w_byte(&w, SPOE_DATA_T_UINT32);
	w_varint(&w, status);
	w_buf(&w, "message", 7);
	w_byte(&w, SPOE_DATA_T_STR);
	w_buf(&w, msg, strlen(msg));
	if (w_finish(&w, out, outlen) != 0)
		return -1;
	return 1; /* send then close */
}

/* ------------------------------------------------------------------ */
/* Converting the received arguments                                  */
/* ------------------------------------------------------------------ */
static bool arg_str(enum spoe_data_type type, const union spoe_data *d, struct bg_str *out)
{
	if (type != SPOE_DATA_T_STR && type != SPOE_DATA_T_BIN)
		return false;
	out->p = d->chk.ptr;
	out->len = d->chk.len;
	return true;
}

static bool arg_int(enum spoe_data_type type, const union spoe_data *d, int64_t *out)
{
	switch (type) {
	case SPOE_DATA_T_INT32:  *out = d->int32; return true;
	case SPOE_DATA_T_UINT32: *out = d->uint32; return true;
	case SPOE_DATA_T_INT64:  *out = d->int64; return true;
	case SPOE_DATA_T_UINT64: *out = d->uint64 > INT64_MAX ? INT64_MAX : (int64_t)d->uint64; return true;
	case SPOE_DATA_T_STR: {
		int64_t v = 0;

		if (d->chk.len == 0 || d->chk.len > 9)
			return false;
		for (size_t i = 0; i < d->chk.len; i++) {
			if (d->chk.ptr[i] < '0' || d->chk.ptr[i] > '9')
				return false;
			v = v * 10 + (d->chk.ptr[i] - '0');
		}
		*out = v;
		return true;
	}
	default:
		return false;
	}
}

static void arg_addr(enum spoe_data_type type, const union spoe_data *d, uint8_t src[16], unsigned *src_len)
{
	if (type == SPOE_DATA_T_IPV4) {
		memcpy(src, &d->ipv4, 4);
		*src_len = 4;
	} else if (type == SPOE_DATA_T_IPV6) {
		memcpy(src, &d->ipv6, 16);
		*src_len = 16;
	}
}

static void fill_request(struct bg_request *req, const char *name, uint64_t nlen,
                         enum spoe_data_type type, const union spoe_data *d)
{
	static const struct { const char *name; size_t off; } strs[] = {
		{ "tls_ciphers", offsetof(struct bg_request, ciphers) },
		{ "tls_exts",    offsetof(struct bg_request, exts) },
		{ "tls_groups",  offsetof(struct bg_request, groups) },
		{ "tls_ecfmt",   offsetof(struct bg_request, ecfmt) },
		{ "tls_proto",   offsetof(struct bg_request, tls_proto) },
		{ "alpn",        offsetof(struct bg_request, alpn) },
		{ "http_ver",    offsetof(struct bg_request, http_ver) },
		{ "ua",          offsetof(struct bg_request, ua) },
		{ "hdr_names",   offsetof(struct bg_request, hdr_names) },
		{ "method",      offsetof(struct bg_request, method) },
		{ "path",        offsetof(struct bg_request, path) },
		{ "key_a",       offsetof(struct bg_request, key_a) },
		{ "key_b",       offsetof(struct bg_request, key_b) },
		{ "token",       offsetof(struct bg_request, token) },
		{ "challenge",   offsetof(struct bg_request, challenge) },
		{ "solution",    offsetof(struct bg_request, solution) },
	};

	if (name_is(name, nlen, "src")) {
		arg_addr(type, d, req->src, &req->src_len);
		return;
	}
	/* only provided if the HAProxy configuration (>= 3.2) sends them */
	if (name_is(name, nlen, "tls_sigalgs")) {
		req->has_sigalgs = arg_str(type, d, &req->sigalgs);
		return;
	}
	if (name_is(name, nlen, "tls_versions")) {
		req->has_versions = arg_str(type, d, &req->versions);
		return;
	}
	if (name_is(name, nlen, "tls_ver")) {
		req->has_tls_ver = arg_int(type, d, &req->tls_ver);
		return;
	}
	if (name_is(name, nlen, "token_required")) {
		int64_t n;

		/* a boolean, or an integer; anything else leaves the token expected */
		if (type == SPOE_DATA_T_BOOL)
			req->token_optional = !d->boolean;
		else if (type != SPOE_DATA_T_STR && arg_int(type, d, &n))
			req->token_optional = n == 0;
		return;
	}
	for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++) {
		if (name_is(name, nlen, strs[i].name)) {
			arg_str(type, d, (struct bg_str *)((char *)req + strs[i].off));
			return;
		}
	}
	/* unknown argument: ignored */
}

static void fill_report(struct bg_report *rep, const char *name, uint64_t nlen,
                        enum spoe_data_type type, const union spoe_data *d)
{
	if (name_is(name, nlen, "status"))
		arg_int(type, d, &rep->status);
	else if (name_is(name, nlen, "src"))
		arg_addr(type, d, rep->src, &rep->src_len);
	else if (name_is(name, nlen, "fp"))
		arg_str(type, d, &rep->fp);
	else if (name_is(name, nlen, "key_a"))
		arg_str(type, d, &rep->key_a);
	else if (name_is(name, nlen, "key_b"))
		arg_str(type, d, &rep->key_b);
	else if (name_is(name, nlen, "outcome"))
		arg_str(type, d, &rep->outcome);
}

/* ------------------------------------------------------------------ */
/* Received frames                                                    */
/* ------------------------------------------------------------------ */
/* supported-versions is a comma-separated list of "major.minor" such as "2.0"
 * or "1.0, 2.0". A peer that announces a minor version of major 2 also speaks
 * the earlier minors, hence 2.0: any "2.<digits>" entry is accepted. */
static bool version_list_ok(const char *s, size_t len)
{
	size_t i = 0;

	while (i < len) {
		size_t b = i, e;

		while (i < len && s[i] != ',')
			i++;
		e = i++;
		while (b < e && s[b] == ' ')
			b++;
		while (e > b && s[e - 1] == ' ')
			e--;
		if (e - b >= 3 && s[b] == SPOP_VERSION[0] && s[b + 1] == '.') {
			size_t k = b + 2;

			while (k < e && s[k] >= '0' && s[k] <= '9')
				k++;
			if (k == e)
				return true;
		}
	}
	return false;
}

static int handle_hello(struct bg_conn_state *st, char *p, char *end,
                        char *out, size_t outcap, size_t *outlen)
{
	struct wbuf w = { out + 4, out + outcap, false };
	bool healthcheck = false, pipelining = false, version_ok = false;

	bg_proto_stats.hellos++;
	while (p < end) {
		char *str;
		uint64_t sz;
		union spoe_data d;
		enum spoe_data_type type;

		if (spoe_decode_buffer(&p, end, &str, &sz) == -1 || sz == 0)
			goto invalid;
		if (spoe_decode_data(&p, end, &d, &type) == -1)
			goto invalid;

		if (name_is(str, sz, "supported-versions")) {
			if (type != SPOE_DATA_T_STR)
				goto invalid;
			version_ok = version_list_ok(d.chk.ptr, d.chk.len);
		} else if (name_is(str, sz, "max-frame-size")) {
			int64_t v;

			if (type == SPOE_DATA_T_STR || !arg_int(type, &d, &v))
				goto invalid;
			if (v < 256)
				return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_BAD_FRAME_SIZE,
				                        "invalid max-frame-size");
			if ((uint64_t)v < st->max_frame_size)
				st->max_frame_size = (uint32_t)v;
		} else if (name_is(str, sz, "healthcheck")) {
			if (type != SPOE_DATA_T_BOOL)
				goto invalid;
			healthcheck = d.boolean;
		} else if (name_is(str, sz, "capabilities")) {
			if (type != SPOE_DATA_T_STR)
				goto invalid;
			for (size_t i = 0; i + 10 <= d.chk.len; i++)
				if (memcmp(d.chk.ptr + i, "pipelining", 10) == 0)
					pipelining = true;
		}
		/* "engine-id" and unknown keys: ignored */
	}
	if (!version_ok)
		return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_BAD_VSN, "unsupported version");

	w_header(&w, SPOE_FRM_T_AGENT_HELLO, 0, 0);
	w_buf(&w, "version", 7);
	w_byte(&w, SPOE_DATA_T_STR);
	w_buf(&w, SPOP_VERSION, 3);
	w_buf(&w, "max-frame-size", 14);
	w_byte(&w, SPOE_DATA_T_UINT32);
	w_varint(&w, st->max_frame_size);
	w_buf(&w, "capabilities", 12);
	w_byte(&w, SPOE_DATA_T_STR);
	if (pipelining)
		w_buf(&w, "pipelining", 10);
	else
		w_buf(&w, "", 0);
	if (w_finish(&w, out, outlen) != 0)
		return -1;
	st->hello_done = true;
	return healthcheck ? 1 : 0;

invalid:
	bg_proto_stats.proto_errors++;
	return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_INVALID, "invalid frame received");
}

static int handle_notify(struct bg_engine *eng, const struct bg_conn_state *st,
                         uint64_t stream_id, uint64_t frame_id,
                         char *p, char *end, char *out, size_t outcap, size_t *outlen,
                         uint64_t mono_now, uint64_t wall_now)
{
	/* the negotiated max-frame-size bounds the frames sent as well */
	size_t acklim = outcap - 4 < st->max_frame_size ? outcap : 4 + (size_t)st->max_frame_size;
	struct wbuf w = { out + 4, out + acklim, false };

	bg_proto_stats.notifies++;
	w_header(&w, SPOE_FRM_T_AGENT_ACK, stream_id, frame_id);

	/* list of messages: name, number of arguments (1 byte), then name + typed data */
	while (p < end) {
		char *mname;
		uint64_t mlen;
		unsigned nargs;
		struct bg_request req;
		struct bg_report rep;
		/* 0 unknown, 1 check-request, 2 report-response, 3 fingerprint,
		 * 4 get-challenge, 5 issue-token, 6 report-denied */
		int kind;

		if (spoe_decode_buffer(&p, end, &mname, &mlen) == -1 || mlen == 0 || p >= end)
			goto invalid;
		nargs = (unsigned char)*p++;
		kind = name_is(mname, mlen, "check-request") ? 1 :
		       name_is(mname, mlen, "report-response") ? 2 :
		       name_is(mname, mlen, "fingerprint") ? 3 :
		       name_is(mname, mlen, "get-challenge") ? 4 :
		       name_is(mname, mlen, "issue-token") ? 5 :
		       name_is(mname, mlen, "report-denied") ? 6 : 0;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));

		for (unsigned i = 0; i < nargs; i++) {
			char *aname;
			uint64_t alen;
			union spoe_data d;
			enum spoe_data_type type;

			if (spoe_decode_buffer(&p, end, &aname, &alen) == -1)
				goto invalid;
			memset(&d, 0, sizeof(d));
			if (spoe_decode_data(&p, end, &d, &type) == -1)
				goto invalid;
			if (kind == 2 || kind == 6)
				fill_report(&rep, aname, alen, type, &d);
			else if (kind != 0)
				fill_request(&req, aname, alen, type, &d);
		}

		if (kind == 1) {
			struct bg_verdict v;

			bg_check_request(eng, &req, &v, mono_now, wall_now);
			/* What HAProxy decides on comes first and must fit. */
			w_setvar_u32(&w, "score", v.score);
			w_setvar_str(&w, "reason", v.reason);
			w_setvar_bool(&w, "token_ok", v.token_ok);
			w_setvar_bool(&w, "token_worn", v.token_worn);
			w_setvar_u32(&w, "src_ok", v.src_ok);
			w_setvar_str(&w, "fp", v.fp);
			w_setvar_str(&w, "ja3", v.ja3);
			/* The counters explain the score. With the smallest frame
			 * size a peer may negotiate (256 bytes) they do not all fit:
			 * those that do not are left out, rather than the verdict. */
			W_IF_ROOM(&w, w_setvar_u32(&w, "fp_rate", v.fp_rate));
			W_IF_ROOM(&w, w_setvar_u32(&w, "fp_fails", v.fp_fails));
			W_IF_ROOM(&w, w_setvar_u32(&w, "fp_denied", v.fp_denied));
			W_IF_ROOM(&w, w_setvar_u32(&w, "fp_ips", v.fp_ips));
			W_IF_ROOM(&w, w_setvar_u32(&w, "tok_rate", v.tok_rate));
			W_IF_ROOM(&w, w_setvar_u32(&w, "tok_ips", v.tok_ips));
			W_IF_ROOM(&w, w_setvar_u32(&w, "key_a_rate", v.key_a_rate));
			W_IF_ROOM(&w, w_setvar_u32(&w, "key_a_fails", v.key_a_fails));
			W_IF_ROOM(&w, w_setvar_u32(&w, "key_b_rate", v.key_b_rate));
			if (bg_debug) {
				char ip[INET6_ADDRSTRLEN] = "-";

				if (req.src_len)
					inet_ntop(req.src_len == 4 ? AF_INET : AF_INET6, req.src, ip, sizeof(ip));
				/* neither User-Agent nor keys in the log: address and fingerprint only */
				fprintf(stderr, "check src=%s fp=%s ja3=%s score=%u reason=%s fp_rate=%u fp_fails=%u fp_ips=%u\n",
				        ip, v.fp[0] ? v.fp : "-", v.ja3[0] ? v.ja3 : "-", v.score, v.reason, v.fp_rate, v.fp_fails, v.fp_ips);
			}
		} else if (kind == 2) {
			bg_report_response(eng, &rep, mono_now);
		} else if (kind == 6) {
			/* A request that HAProxy refused never gets a response from
			 * the application. The agent has to know, or the refused
			 * requests would pass for answered ones that did not fail. */
			rep.outcome = (struct bg_str){ "", 0 };
			rep.denied = true;
			rep.status = 0;
			bg_report_response(eng, &rep, mono_now);
		} else if (kind == 3) {
			/* Stage 0: the fingerprints and nothing else. They are a
			 * property of the TLS connection, hence the session scope:
			 * HAProxy asks once per connection, not once per request.
			 * Nothing is set when there is no fingerprint, so that
			 * "-m found" in HAProxy means "has a fingerprint". */
			char fp[BG_FP_MAX + 1], ja3[BG_FP_HEX_LEN + 1];

			bg_fingerprint(eng, &req, fp, ja3);
			if (fp[0])
				w_setvar_scoped_str(&w, SPOE_SCOPE_SESS, "fp", fp);
			if (ja3[0])
				w_setvar_scoped_str(&w, SPOE_SCOPE_SESS, "ja3", ja3);
			if (bg_debug)
				fprintf(stderr, "fingerprint fp=%s ja3=%s\n", fp[0] ? fp : "-", ja3[0] ? ja3 : "-");
		} else if (kind == 4) {
			/* Nothing is set when no challenge can be made (no
			 * fingerprint, no secret): "-m found" tells in HAProxy. */
			char challenge[BG_MAX_CHALLENGE + 1];
			unsigned bits = bg_get_challenge(eng, &req, challenge, mono_now, wall_now);

			if (challenge[0]) {
				w_setvar_str(&w, "challenge", challenge);
				w_setvar_u32(&w, "pow_bits", bits);
			}
			if (bg_debug)
				fprintf(stderr, "get-challenge %s\n", challenge[0] ? "made" : "none");
		} else if (kind == 5) {
			/* Either the token and its lifetime, or the reason. */
			char token[BG_MAX_TOKEN + 1];
			const char *why = bg_issue_token(eng, &req, token, wall_now);

			if (!why) {
				w_setvar_str(&w, "token", token);
				w_setvar_u32(&w, "token_ttl", bg_engine_config(eng)->token_ttl);
			} else {
				w_setvar_str(&w, "issue_err", why);
			}
			if (bg_debug)
				fprintf(stderr, "issue-token %s\n", why ? why : "issued");
		}
	}
	if (w_finish(&w, out, outlen) != 0)
		return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_TOO_BIG, "frame is too big");
	return 0;

invalid:
	bg_proto_stats.proto_errors++;
	return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_INVALID, "invalid frame received");
}

int bg_proto_handle(struct bg_engine *eng, struct bg_conn_state *st,
                    char *frame, size_t len, char *out, size_t outcap, size_t *outlen,
                    uint64_t mono_now, uint64_t wall_now)
{
	char *p = frame, *end = frame + len;
	uint64_t stream_id, frame_id;
	uint32_t flags;
	unsigned char type;

	*outlen = 0;
	bg_proto_stats.frames++;
	if (outcap < BG_MAX_REPLY)
		return -1;
	/* minimal header: type (1) + flags (4) + stream-id (>=1) + frame-id (>=1) */
	if (len < 7 || len > st->max_frame_size)
		goto invalid;
	type = (unsigned char)*p++;
	memcpy(&flags, p, 4);
	flags = ntohl(flags);
	p += 4;
	if (decode_varint(&p, end, &stream_id) == -1 || decode_varint(&p, end, &frame_id) == -1)
		goto invalid;

	if (!st->hello_done) {
		/* the first frame must be a complete HELLO, with no identifiers */
		if (type != SPOE_FRM_T_HAPROXY_HELLO || stream_id != 0 || frame_id != 0)
			goto invalid;
		if (!(flags & SPOE_FRM_FL_FIN))
			return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_FRAG_NOT_SUPPORTED,
			                        "fragmentation not supported");
		return handle_hello(st, p, end, out, outcap, outlen);
	}

	switch (type) {
	case SPOE_FRM_T_HAPROXY_NOTIFY:
		if (!(flags & SPOE_FRM_FL_FIN))
			return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_FRAG_NOT_SUPPORTED,
			                        "fragmentation not supported");
		return handle_notify(eng, st, stream_id, frame_id, p, end, out, outcap, outlen,
		                     mono_now, wall_now);
	case SPOE_FRM_T_HAPROXY_DISCON:
		bg_proto_stats.disconnects++;
		return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_NONE, "normal");
	case SPOE_FRM_T_HAPROXY_HELLO:
		goto invalid; /* second HELLO on the same connection */
	default:
		return 0;     /* unknown type: ignored, as the protocol requires */
	}

invalid:
	bg_proto_stats.proto_errors++;
	return reply_disconnect(out, outcap, outlen, SPOE_FRM_ERR_INVALID, "invalid frame received");
}
