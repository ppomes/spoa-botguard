/* SPOP frame builder for the tests (HAProxy side). GPL v2 or later. */
#ifndef TEST_FRAMES_H
#define TEST_FRAMES_H
#include <arpa/inet.h>
#include <string.h>
#include "bg.h"
#include "spop/spop_functions.h"

struct fb { char buf[BG_MAX_FRAME]; char *p, *end; };

static inline void fb_init(struct fb *f, unsigned char type, uint64_t sid, uint64_t fid)
{
	uint32_t flags = htonl(SPOE_FRM_FL_FIN);

	f->p = f->buf; f->end = f->buf + sizeof(f->buf);
	*f->p++ = (char)type;
	memcpy(f->p, &flags, 4); f->p += 4;
	encode_varint(sid, &f->p, f->end);
	encode_varint(fid, &f->p, f->end);
}
static inline void fb_name(struct fb *f, const char *s) { spoe_encode_buffer(s, strlen(s), &f->p, f->end); }
static inline void fb_str(struct fb *f, const char *name, const char *val)
{
	fb_name(f, name); *f->p++ = SPOE_DATA_T_STR; spoe_encode_buffer(val, strlen(val), &f->p, f->end);
}
static inline void fb_int(struct fb *f, const char *name, uint64_t v)
{
	fb_name(f, name); *f->p++ = SPOE_DATA_T_INT64; encode_varint(v, &f->p, f->end);
}
static inline void fb_bool(struct fb *f, const char *name, int v)
{
	fb_name(f, name); *f->p++ = (char)(SPOE_DATA_T_BOOL | (v ? SPOE_DATA_FL_TRUE : 0));
}
static inline void fb_ip4(struct fb *f, const char *name, const char *ip)
{
	fb_name(f, name); *f->p++ = SPOE_DATA_T_IPV4; inet_pton(AF_INET, ip, f->p); f->p += 4;
}
static inline void fb_msg(struct fb *f, const char *name, unsigned nargs) { fb_name(f, name); *f->p++ = (char)nargs; }
static inline size_t fb_len(const struct fb *f) { return (size_t)(f->p - f->buf); }

static inline void fb_hello(struct fb *f, int healthcheck)
{
	fb_init(f, SPOE_FRM_T_HAPROXY_HELLO, 0, 0);
	fb_str(f, "supported-versions", "2.0");
	fb_name(f, "max-frame-size"); *f->p++ = SPOE_DATA_T_UINT32; encode_varint(16380, &f->p, f->end);
	fb_str(f, "capabilities", "pipelining");
	if (healthcheck)
		fb_bool(f, "healthcheck", 1);
	fb_str(f, "engine-id", "6bf1d5bb-test");
}

#define T_CIPHERS "4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255"
#define T_EXTS    "0-11-10-16-22-23-49-13-43-45-51-21"
#define T_GROUPS  "29-23-30-25-24"

static inline void fb_check(struct fb *f, uint64_t sid, const char *src, const char *ua,
                            const char *http_ver, const char *alpn, const char *key_a,
                            const char *key_b, const char *token)
{
	fb_init(f, SPOE_FRM_T_HAPROXY_NOTIFY, sid, 1);
	fb_msg(f, "check-request", 16);
	fb_ip4(f, "src", src);
	fb_int(f, "tls_ver", 771);
	fb_str(f, "tls_ciphers", T_CIPHERS);
	fb_str(f, "tls_exts", T_EXTS);
	fb_str(f, "tls_groups", T_GROUPS);
	fb_str(f, "tls_ecfmt", "0-1-2");
	fb_str(f, "tls_proto", "TLSv1.3");
	fb_str(f, "alpn", alpn);
	fb_str(f, "http_ver", http_ver);
	fb_str(f, "ua", ua);
	fb_str(f, "hdr_names", "host,user-agent,accept");
	fb_str(f, "method", "POST");
	fb_str(f, "path", "/api/login");
	fb_str(f, "key_a", key_a);
	fb_str(f, "key_b", key_b);
	fb_str(f, "token", token);
}

static inline void fb_report(struct fb *f, uint64_t sid, int status, const char *src, const char *fp,
                             const char *key_a, const char *key_b)
{
	fb_init(f, SPOE_FRM_T_HAPROXY_NOTIFY, sid, 2);
	fb_msg(f, "report-response", 5);
	fb_ip4(f, "src", src);
	fb_int(f, "status", (uint64_t)status);
	fb_str(f, "fp", fp);
	fb_str(f, "key_a", key_a);
	fb_str(f, "key_b", key_b);
}
#endif
