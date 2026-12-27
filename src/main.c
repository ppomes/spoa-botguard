/*
 * spoa-botguard - main program: TCP listener, single epoll loop, signals.
 * License: GPL v2 or later (see bg.h).
 *
 * A single thread, no locks. Each HAProxy connection has two fixed-size
 * buffers; when the write buffer is full, reading is suspended until it
 * drains.
 *
 * Signals: SIGHUP reloads the configuration, SIGUSR1 writes the internal
 * counters to stderr, SIGTERM/SIGINT shut down cleanly.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "bg.h"

#define RBUF_SIZE (4u + BG_MAX_FRAME)
#define WBUF_SIZE (16u * BG_MAX_REPLY)
#define LAT_RING  65536u

struct conn {
	int      fd;
	int      slot;             /* index in conns[] */
	bool     closing;          /* close once the write buffer is empty */
	uint32_t events;           /* current epoll mask */
	struct bg_conn_state st;
	size_t   rlen;
	size_t   wlen, woff;
	char     rbuf[RBUF_SIZE];
	char     wbuf[WBUF_SIZE];
};

static volatile sig_atomic_t got_term, got_hup, got_usr1;
static int epfd = -1;
static int nconns;
static struct conn *conns[BG_MAX_CONNS];
static uint64_t conns_accepted, conns_refused;

/* Processing time of the latest NOTIFY frames (ns), for the percentiles. */
static uint32_t lat_ring[LAT_RING];
static uint64_t lat_count;

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		got_hup = 1;
	else if (sig == SIGUSR1)
		got_usr1 = 1;
	else
		got_term = 1;
}

static uint64_t now_ns(clockid_t clk)
{
	struct timespec ts;

	clock_gettime(clk, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return (x > y) - (x < y);
}

static void dump_stats(const struct bg_engine *eng)
{
	static uint32_t sorted[LAT_RING];
	const struct bg_stats *s = bg_engine_stats(eng);
	size_t n = lat_count < LAT_RING ? (size_t)lat_count : LAT_RING;

	fprintf(stderr,
	        "stats conns=%d accepted=%llu refused=%llu frames=%llu notifies=%llu hellos=%llu "
	        "disconnects=%llu proto_errors=%llu checks=%llu reports=%llu failures=%llu "
	        "fp_invalid=%llu evict_fp=%llu evict_key_a=%llu evict_key_b=%llu evict_pair=%llu "
	        "score_ge50=%llu score_ge80=%llu fingerprints=%llu "
	        "token_valid=%llu token_invalid=%llu token_absent=%llu "
	        "challenges=%llu tokens_issued=%llu issue_refused=%llu denied=%llu "
	        "challenges_hard=%llu token_worn=%llu evict_tok=%llu\n",
	        nconns, (unsigned long long)conns_accepted, (unsigned long long)conns_refused,
	        (unsigned long long)bg_proto_stats.frames, (unsigned long long)bg_proto_stats.notifies,
	        (unsigned long long)bg_proto_stats.hellos, (unsigned long long)bg_proto_stats.disconnects,
	        (unsigned long long)bg_proto_stats.proto_errors,
	        (unsigned long long)s->checks, (unsigned long long)s->reports,
	        (unsigned long long)s->failures_counted, (unsigned long long)s->fp_invalid,
	        (unsigned long long)s->evict_fp, (unsigned long long)s->evict_key_a,
	        (unsigned long long)s->evict_key_b, (unsigned long long)s->evict_pair,
	        (unsigned long long)s->score_ge50, (unsigned long long)s->score_ge80,
	        (unsigned long long)s->fingerprints,
	        (unsigned long long)s->token_valid, (unsigned long long)s->token_invalid,
	        (unsigned long long)s->token_absent,
	        (unsigned long long)s->challenges, (unsigned long long)s->tokens_issued,
	        (unsigned long long)s->issue_refused, (unsigned long long)s->denied,
	        (unsigned long long)s->challenges_hard, (unsigned long long)s->token_worn,
	        (unsigned long long)s->evict_tok);
	if (n) {
		memcpy(sorted, lat_ring, n * sizeof(uint32_t));
		qsort(sorted, n, sizeof(uint32_t), cmp_u32);
		fprintf(stderr, "stats notify_ns samples=%zu p50=%u p99=%u max=%u\n",
		        n, sorted[n / 2], sorted[(n * 99) / 100], sorted[n - 1]);
	}
}

static void conn_close(struct conn *c)
{
	epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
	close(c->fd);
	conns[c->slot] = NULL;
	free(c);
	nconns--;
}

static void conn_update_events(struct conn *c)
{
	struct epoll_event ev;
	uint32_t want = 0;

	if (!c->closing && WBUF_SIZE - c->wlen >= BG_MAX_REPLY)
		want |= EPOLLIN;
	if (c->wlen > c->woff)
		want |= EPOLLOUT;
	if (want == c->events)
		return;
	ev.events = want;
	ev.data.ptr = c;
	epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
	c->events = want;
}

/* Returns -1 if the connection was closed. */
static int conn_flush(struct conn *c)
{
	while (c->woff < c->wlen) {
		ssize_t n = send(c->fd, c->wbuf + c->woff, c->wlen - c->woff, MSG_NOSIGNAL);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			conn_close(c);
			return -1;
		}
		c->woff += (size_t)n;
	}
	c->woff = c->wlen = 0;
	if (c->closing) {
		conn_close(c);
		return -1;
	}
	return 0;
}

/* Handles the complete frames of the read buffer, as long as the write buffer
 * has room for one more reply. Returns -1 if the connection was closed. */
static int conn_process_frames(struct conn *c, struct bg_engine *eng)
{
	size_t off = 0;

	while (!c->closing && c->rlen - off >= 4 && WBUF_SIZE - c->wlen >= BG_MAX_REPLY) {
		uint32_t flen;
		size_t outlen = 0;
		uint64_t t0;
		int ret;

		memcpy(&flen, c->rbuf + off, 4);
		flen = ntohl(flen);
		if (flen > c->st.max_frame_size) {
			conn_close(c); /* announced frame is too large: drop the connection */
			return -1;
		}
		if (c->rlen - off - 4 < flen)
			break; /* incomplete frame */

		t0 = now_ns(CLOCK_MONOTONIC);
		ret = bg_proto_handle(eng, &c->st, c->rbuf + off + 4, flen,
		                      c->wbuf + c->wlen, WBUF_SIZE - c->wlen, &outlen,
		                      t0 / 1000000000ULL, (uint64_t)time(NULL));
		if ((unsigned char)c->rbuf[off + 4] == 3 /* NOTIFY */) {
			uint64_t dt = now_ns(CLOCK_MONOTONIC) - t0;

			lat_ring[lat_count++ % LAT_RING] = dt > UINT32_MAX ? UINT32_MAX : (uint32_t)dt;
		}
		off += 4 + (size_t)flen;
		if (ret < 0) {
			conn_close(c);
			return -1;
		}
		c->wlen += outlen;
		if (ret > 0)
			c->closing = true;
	}
	if (off) {
		memmove(c->rbuf, c->rbuf + off, c->rlen - off);
		c->rlen -= off;
	}
	return 0;
}

/* Handles every complete frame in the read buffer. */
static void conn_process(struct conn *c, struct bg_engine *eng)
{
	for (;;) {
		bool stalled;

		if (conn_process_frames(c, eng) != 0)
			return;
		/* stopped for lack of write space, possibly with frames left over */
		stalled = !c->closing && WBUF_SIZE - c->wlen < BG_MAX_REPLY;
		if (conn_flush(c) != 0)
			return;
		/* If the replies went out at once, nothing will wake this connection
		 * up for the frames left in the read buffer: resume them here. If
		 * some output is still pending, EPOLLOUT does it. */
		if (!stalled || c->wlen != 0)
			break;
	}
	conn_update_events(c);
}

static void conn_readable(struct conn *c, struct bg_engine *eng)
{
	ssize_t n;

	if (c->rlen == RBUF_SIZE) { /* buffer full: process before reading again */
		conn_process(c, eng);
		return;
	}
	n = recv(c->fd, c->rbuf + c->rlen, RBUF_SIZE - c->rlen, 0);
	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
		conn_close(c);
		return;
	}
	if (n > 0)
		c->rlen += (size_t)n;
	conn_process(c, eng);
}

static void do_accept(int lfd)
{
	for (;;) {
		struct epoll_event ev;
		struct conn *c;
		int one = 1;
		int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (fd < 0)
			return;
		if (nconns >= BG_MAX_CONNS || !(c = calloc(1, sizeof(*c)))) {
			conns_refused++;
			close(fd);
			continue;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		c->fd = fd;
		for (c->slot = 0; conns[c->slot]; c->slot++)
			; /* a free slot exists: nconns < BG_MAX_CONNS */
		bg_conn_state_init(&c->st);
		c->events = EPOLLIN;
		ev.events = EPOLLIN;
		ev.data.ptr = c;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
			close(fd);
			free(c);
			continue;
		}
		conns[c->slot] = c;
		nconns++;
		conns_accepted++;
	}
}

static int listen_on(const char *addr, int port)
{
	struct sockaddr_in sa;
	int one = 1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 128) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void usage(const char *prog)
{
	fprintf(stderr,
	        "Usage: %s [-l address] [-p port] [-c file.conf] [-d]\n"
	        "       %s -c file.conf -m <fingerprint> <lifetime_s>   (mints a test token)\n"
	        "       %s [-c file.conf] -r <events> [-t score]... [-n count] [-d]   (replays a log)\n"
	        "  -l address   IPv4 listening address (default 127.0.0.1)\n"
	        "  -p port      listening port (default 12345)\n"
	        "  -c file      configuration file (default: built-in values)\n"
	        "  -d           one log line per scored request\n"
	        "  -r events    replays recorded requests (\"-\": standard input) through the\n"
	        "               engine, with their own clock, and reports what would be caught\n"
	        "  -t score     score threshold to report on (default: 50 and 80; up to %d)\n"
	        "  -n count     entries listed per category in the report (default 10)\n",
	        prog, prog, prog, BG_REPLAY_MAX_THRESHOLDS);
}

static int mint(const struct bg_config *cfg, const char *fp, const char *ttl)
{
	char tok[BG_MAX_TOKEN], nonce[17];
	unsigned char rnd[8];
	FILE *f = fopen("/dev/urandom", "r");

	if (!f || fread(rnd, 1, sizeof(rnd), f) != sizeof(rnd)) {
		fprintf(stderr, "random source unavailable\n");
		if (f)
			fclose(f);
		return 1;
	}
	fclose(f);
	for (int i = 0; i < 8; i++)
		snprintf(nonce + 2 * i, 3, "%02x", rnd[i]);
	if (bg_token_mint(cfg, fp, (uint64_t)time(NULL) + strtoull(ttl, NULL, 10), nonce,
	                  tok, sizeof(tok)) < 0) {
		fprintf(stderr, "cannot mint token (empty token_secret?)\n");
		return 1;
	}
	puts(tok);
	return 0;
}

/* Parses a decimal option value in [lo, hi]; false if it is anything else. */
static bool opt_uint(const char *s, long lo, long hi, unsigned *out)
{
	char *endp;
	long v;

	errno = 0;
	v = strtol(s, &endp, 10);
	if (errno || endp == s || *endp != '\0' || v < lo || v > hi)
		return false;
	*out = (unsigned)v;
	return true;
}

static int replay(const struct bg_config *cfg, const char *path, struct bg_replay_opts *o)
{
	struct bg_replay_result res;
	FILE *in = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
	int ret;

	if (!in) {
		fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
		return 2;
	}
	if (o->nthresholds == 0) {
		o->thresholds[0] = 50;
		o->thresholds[1] = 80;
		o->nthresholds = 2;
	}
	ret = bg_replay(cfg, in, stdout, o, &res);
	if (in != stdin)
		fclose(in);
	if (ret != 0) {
		fprintf(stderr, "replay of %s failed (read error or out of memory)\n", path);
		return 1;
	}
	if (res.skipped > 5)
		fprintf(stderr, "replay: %llu lines skipped in all\n", (unsigned long long)res.skipped);
	if (fflush(stdout) != 0 || ferror(stdout)) {
		fprintf(stderr, "cannot write the report: %s\n", strerror(errno));
		return 1;
	}
	/* a file with nothing usable in it is an error, not an empty report */
	return res.events ? 0 : 1;
}

int main(int argc, char **argv)
{
	const char *addr = "127.0.0.1", *conf = NULL, *mint_fp = NULL, *replay_path = NULL;
	struct bg_replay_opts ropts = { .top = 10 };
	struct epoll_event evs[64], ev, evsig;
	struct bg_config cfg;
	struct bg_engine *eng;
	sigset_t blocked;
	char err[256], *endp;
	long lport;
	int port = 12345, lfd, sigfd, opt;

	while ((opt = getopt(argc, argv, "l:p:c:m:r:t:n:dh")) != -1) {
		switch (opt) {
		case 'l': addr = optarg; break;
		case 'p':
			errno = 0;
			lport = strtol(optarg, &endp, 10);
			if (errno || endp == optarg || *endp != '\0' || lport < 1 || lport > 65535) {
				fprintf(stderr, "invalid port: %s\n", optarg);
				return 2;
			}
			port = (int)lport;
			break;
		case 'c': conf = optarg; break;
		case 'm': mint_fp = optarg; break;
		case 'r': replay_path = optarg; break;
		case 't':
			if (ropts.nthresholds == BG_REPLAY_MAX_THRESHOLDS ||
			    !opt_uint(optarg, 1, 100, &ropts.thresholds[ropts.nthresholds])) {
				fprintf(stderr, "invalid or extra score threshold: %s\n", optarg);
				return 2;
			}
			ropts.nthresholds++;
			break;
		case 'n':
			if (!opt_uint(optarg, 1, 1000000, &ropts.top)) {
				fprintf(stderr, "invalid count: %s\n", optarg);
				return 2;
			}
			break;
		case 'd': bg_debug = 1; break;
		default:  usage(argv[0]); return opt == 'h' ? 0 : 2;
		}
	}
	bg_config_defaults(&cfg);
	if (conf && bg_config_load(&cfg, conf, err, sizeof(err)) != 0) {
		fprintf(stderr, "configuration: %s\n", err);
		return 2;
	}
	if (mint_fp) {
		if (optind >= argc) {
			usage(argv[0]);
			return 2;
		}
		return mint(&cfg, mint_fp, argv[optind]);
	}
	if (replay_path) {
		ropts.verbose = bg_debug != 0;
		return replay(&cfg, replay_path, &ropts);
	}
	if (port <= 0 || port > 65535) {
		usage(argv[0]);
		return 2;
	}

	/* The handled signals are blocked and read from a signalfd that sits in
	 * the epoll set. A signal therefore wakes the loop up even if it arrives
	 * just before the wait, and it is also seen when traffic keeps the loop
	 * busy, because the descriptor is read after every wait. */
	sigemptyset(&blocked);
	sigaddset(&blocked, SIGTERM);
	sigaddset(&blocked, SIGINT);
	sigaddset(&blocked, SIGHUP);
	sigaddset(&blocked, SIGUSR1);
	sigprocmask(SIG_BLOCK, &blocked, NULL);
	sigfd = signalfd(-1, &blocked, SFD_NONBLOCK | SFD_CLOEXEC);
	signal(SIGPIPE, SIG_IGN);

	eng = bg_engine_new(&cfg);
	if (!eng) {
		fprintf(stderr, "cannot initialise the engine\n");
		return 1;
	}
	lfd = listen_on(addr, port);
	epfd = epoll_create1(EPOLL_CLOEXEC);
	if (lfd < 0 || epfd < 0 || sigfd < 0) {
		fprintf(stderr, "cannot listen on %s:%d: %s\n", addr, port, strerror(errno));
		bg_engine_free(eng);
		return 1;
	}
	ev.events = EPOLLIN;
	ev.data.ptr = NULL; /* NULL = listening socket */
	evsig.events = EPOLLIN;
	evsig.data.ptr = &sigfd; /* only there to wake the loop up */
	/* Without the listener nothing is served; without the signalfd the
	 * blocked signals would never be seen while the loop is idle. */
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev) != 0 ||
	    epoll_ctl(epfd, EPOLL_CTL_ADD, sigfd, &evsig) != 0) {
		fprintf(stderr, "cannot register the listener or the signals: %s\n", strerror(errno));
		close(lfd);
		close(sigfd);
		close(epfd);
		bg_engine_free(eng);
		return 1;
	}
	fprintf(stderr, "botguard listening on %s:%d (window %us)\n", addr, port, cfg.window_secs);

	while (!got_term) {
		int n = epoll_wait(epfd, evs, 64, -1);
		struct signalfd_siginfo si;

		/* pending signals, whatever the wait returned */
		while (read(sigfd, &si, sizeof(si)) == (ssize_t)sizeof(si))
			on_signal((int)si.ssi_signo);
		if (got_term)
			break;

		if (got_hup) {
			got_hup = 0;
			if (conf && bg_config_load(&cfg, conf, err, sizeof(err)) == 0) {
				bg_engine_set_config(eng, &cfg);
				fprintf(stderr, "configuration reloaded\n");
			} else {
				fprintf(stderr, "configuration not reloaded: %s\n", conf ? err : "no file");
			}
		}
		if (got_usr1) {
			got_usr1 = 0;
			dump_stats(eng);
		}
		for (int i = 0; i < n; i++) {
			struct conn *c = evs[i].data.ptr;

			if (!c) {
				do_accept(lfd);
				continue;
			}
			if ((void *)c == (void *)&sigfd)
				continue; /* already read above */
			/* A connection appears only once per batch: no use after free. */
			if (evs[i].events & (EPOLLERR | EPOLLHUP)) {
				conn_close(c);
			} else if (evs[i].events & EPOLLOUT) {
				if (conn_flush(c) == 0)
					conn_process(c, eng); /* resume the pending frames */
			} else if (evs[i].events & EPOLLIN) {
				conn_readable(c, eng);
			}
		}
	}

	dump_stats(eng);
	/* Free everything, so that leak analysis comes out clean. */
	close(lfd);
	close(sigfd);
	for (int i = 0; i < BG_MAX_CONNS; i++)
		if (conns[i])
			conn_close(conns[i]);
	close(epfd);
	bg_engine_free(eng);
	return 0;
}
