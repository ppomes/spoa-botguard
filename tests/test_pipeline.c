/* Integration test of the event loop: starts the real binary, sends one burst
 * of pipelined NOTIFY frames and waits for every ACK.
 * GPL v2 or later.
 *
 * The burst is sized so that the replies overflow the per-connection write
 * buffer while every request is already sitting in the read buffer: the agent
 * has to resume the buffered frames by itself once the replies are flushed,
 * because the peer sends nothing more and no socket event will wake it up. */
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bg.h"
#include "frames.h"

#define BURST 200

static pid_t agent = -1;

static void stop_agent(void)
{
	if (agent > 0) {
		kill(agent, SIGTERM);
		waitpid(agent, NULL, 0);
		agent = -1;
	}
}

static int fail(const char *msg)
{
	fprintf(stderr, "FAIL pipeline: %s\n", msg);
	stop_agent();
	return 1;
}

static size_t put_frame(char *dst, const struct fb *f)
{
	uint32_t n = htonl((uint32_t)fb_len(f));

	memcpy(dst, &n, 4);
	memcpy(dst + 4, f->buf, fb_len(f));
	return 4 + fb_len(f);
}

int main(int argc, char **argv)
{
	const char *bin = argc > 1 ? argv[1] : "./botguard";
	static char req[4 + BG_MAX_FRAME], in[1u << 16];
	struct sockaddr_in sa;
	socklen_t slen = sizeof(sa);
	struct fb f;
	char port[8];
	size_t reqlen, inlen = 0, off = 0;
	unsigned frames = 0, acks = 0;
	struct timespec t0, t1;
	int fd, probe;

	/* a free port: bind to 0, read the number back, release it */
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	probe = socket(AF_INET, SOCK_STREAM, 0);
	if (probe < 0 || bind(probe, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
	    getsockname(probe, (struct sockaddr *)&sa, &slen) != 0)
		return fail("no free port");
	close(probe);
	snprintf(port, sizeof(port), "%u", (unsigned)ntohs(sa.sin_port));

	agent = fork();
	if (agent == 0) {
		if (!freopen("/dev/null", "w", stderr))
			_exit(126);
		execl(bin, bin, "-l", "127.0.0.1", "-p", port, (char *)NULL);
		_exit(127);
	}
	if (agent < 0)
		return fail("fork");

	for (int tries = 0; ; tries++) {
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0)
			break;
		if (fd >= 0)
			close(fd);
		if (tries == 200 || waitpid(agent, NULL, WNOHANG) == agent) {
			agent = -1;
			return fail("the agent does not listen");
		}
		usleep(10000);
	}

	/* HELLO, then BURST minimal NOTIFY frames, in a single write */
	fb_hello(&f, 0);
	reqlen = put_frame(req, &f);
	for (unsigned i = 0; i < BURST; i++) {
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, i + 1, 1);
		fb_msg(&f, "check-request", 0);
		if (reqlen + 4 + fb_len(&f) > sizeof(req))
			return fail("burst larger than the agent read buffer");
		reqlen += put_frame(req + reqlen, &f);
	}
	if (send(fd, req, reqlen, MSG_NOSIGNAL) != (ssize_t)reqlen)
		return fail("short write");

	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (frames < BURST + 1) {
		struct pollfd pfd = { fd, POLLIN, 0 };
		ssize_t n;
		long ms;

		clock_gettime(CLOCK_MONOTONIC, &t1);
		ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		if (ms >= 3000 || poll(&pfd, 1, (int)(3000 - ms)) <= 0)
			break;
		n = recv(fd, in + inlen, sizeof(in) - inlen, 0);
		if (n <= 0)
			break;
		inlen += (size_t)n;
		while (inlen - off >= 5) {
			uint32_t flen;

			memcpy(&flen, in + off, 4);
			flen = ntohl(flen);
			if (inlen - off - 4 < flen)
				break;
			frames++;
			if ((unsigned char)in[off + 4] == SPOE_FRM_T_AGENT_ACK)
				acks++;
			off += 4 + (size_t)flen;
		}
		memmove(in, in + off, inlen - off);
		inlen -= off;
		off = 0;
	}
	close(fd);
	if (acks != BURST) {
		fprintf(stderr, "FAIL pipeline: %u ACK received for %u NOTIFY sent in one burst\n", acks, BURST);
		stop_agent();
		return 1;
	}
	stop_agent();
	printf("pipeline: %u NOTIFY in one burst, %u ACK\n", BURST, acks);
	return 0;
}
