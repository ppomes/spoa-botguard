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
#define FLOODERS 4

static pid_t agent = -1;
static char agent_log[] = "/tmp/botguard-pipeline-XXXXXX"; /* stderr of the agent */
static int agent_log_fd = -1;

/* Copies what the agent wrote on stderr (sanitizer reports included). */
static void show_agent_log(void)
{
	char buf[4096];
	ssize_t n;

	if (agent_log_fd < 0 || lseek(agent_log_fd, 0, SEEK_SET) != 0)
		return;
	fprintf(stderr, "--- agent stderr ---\n");
	while ((n = read(agent_log_fd, buf, sizeof(buf))) > 0)
		fwrite(buf, 1, (size_t)n, stderr);
	fprintf(stderr, "--- end of agent stderr ---\n");
}

static void drop_agent_log(void)
{
	if (agent_log_fd >= 0) {
		close(agent_log_fd);
		unlink(agent_log);
		agent_log_fd = -1;
	}
}

/* Waits up to <ms> for the agent to exit. If it does not, kills it, so that
 * the test never hangs on an agent that ignores SIGTERM. Returns 0 if the
 * agent exited by itself with status 0: a sanitizer report at shutdown makes
 * the instrumented binary exit non-zero. */
static int reap_agent(int ms)
{
	int status = 0;

	if (agent <= 0)
		return -1;
	for (; ms > 0; ms -= 10) {
		if (waitpid(agent, &status, WNOHANG) == agent) {
			agent = -1;
			return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
		}
		usleep(10000);
	}
	kill(agent, SIGKILL);
	waitpid(agent, NULL, 0);
	agent = -1;
	return -1;
}

/* Stops the agent and reaps it; same result as reap_agent(). */
static int stop_agent(void)
{
	if (agent <= 0)
		return -1;
	kill(agent, SIGTERM);
	return reap_agent(2000);
}

static int fail(const char *msg)
{
	fprintf(stderr, "FAIL pipeline: %s\n", msg);
	stop_agent();
	show_agent_log();
	drop_agent_log();
	return 1;
}

static size_t put_frame(char *dst, const struct fb *f)
{
	uint32_t n = htonl((uint32_t)fb_len(f));

	memcpy(dst, &n, 4);
	memcpy(dst + 4, f->buf, fb_len(f));
	return 4 + fb_len(f);
}

/* Walks <n> received bytes as a stream of frames and returns true once an
 * AGENT-ACK has been seen. <hdr>/<hlen> hold a partial frame header and <skip>
 * the bytes left in the current frame, so that frames may be split anywhere
 * between two recv() calls. */
static bool saw_ack(const char *buf, size_t n, unsigned char hdr[5], size_t *hlen, size_t *skip)
{
	bool ack = false;
	size_t i = 0;

	while (i < n) {
		if (*skip > 0) {
			size_t take = n - i < *skip ? n - i : *skip;

			*skip -= take;
			i += take;
			continue;
		}
		hdr[(*hlen)++] = (unsigned char)buf[i++];
		if (*hlen == 5) {
			uint32_t flen;

			memcpy(&flen, hdr, 4);
			flen = ntohl(flen);
			if (flen == 0)
				_exit(1); /* not a frame: the type byte is part of it */
			if (hdr[4] == SPOE_FRM_T_AGENT_ACK)
				ack = true;
			*skip = flen - 1;
			*hlen = 0;
		}
	}
	return ack;
}

/* Child process: floods the agent with NOTIFY frames for a few seconds, so
 * that its event loop always finds a descriptor ready. Writes one byte to
 * <ready_fd> once the agent has acknowledged one of these NOTIFY frames: the
 * reply to HELLO alone proves nothing about the flood. */
static void flood(const struct sockaddr_in *sa, int ready_fd)
{
	static char burst[4 + BG_MAX_FRAME], sink[1u << 16];
	struct fb f;
	size_t len, hlen = 0, skip = 0;
	unsigned char hdr[5];
	ssize_t n;
	time_t end = time(NULL) + 8;
	bool announced = false;
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0 || connect(fd, (const struct sockaddr *)sa, sizeof(*sa)) != 0)
		_exit(1);
	fb_hello(&f, 0);
	len = put_frame(burst, &f);
	if (send(fd, burst, len, MSG_NOSIGNAL) != (ssize_t)len)
		_exit(1);
	len = 0;
	for (unsigned i = 0; i < 50; i++) {
		fb_init(&f, SPOE_FRM_T_HAPROXY_NOTIFY, i + 1, 1);
		fb_msg(&f, "check-request", 0);
		len += put_frame(burst + len, &f);
	}
	while (time(NULL) < end) {
		if (send(fd, burst, len, MSG_NOSIGNAL) <= 0)
			break; /* the agent is gone */
		while ((n = recv(fd, sink, sizeof(sink), MSG_DONTWAIT)) > 0) {
			if (saw_ack(sink, (size_t)n, hdr, &hlen, &skip) && !announced) {
				announced = true;
				if (write(ready_fd, "r", 1) != 1)
					_exit(1);
			}
		}
	}
	_exit(0);
}

/* A signal must be handled while traffic keeps the event loop busy: SIGTERM
 * sent under a flood has to stop the agent at once, not when the flood ends.
 * Returns 0 if the agent exited cleanly in time. */
static int stop_under_flood(const struct sockaddr_in *sa)
{
	pid_t kids[FLOODERS];
	int ready[2], nready = 0, ret = -1;
	bool load_ok = true;
	char c;

	if (pipe(ready) != 0)
		return -1;
	for (int i = 0; i < FLOODERS; i++) {
		kids[i] = fork();
		if (kids[i] == 0) {
			close(ready[0]);
			flood(sa, ready[1]);
		}
		if (kids[i] < 0)
			load_ok = false;
	}
	close(ready[1]);
	/* every worker must be exchanging frames with the agent... */
	while (load_ok && nready < FLOODERS) {
		struct pollfd pfd = { ready[0], POLLIN, 0 };

		if (poll(&pfd, 1, 3000) <= 0 || read(ready[0], &c, 1) != 1)
			load_ok = false;
		else
			nready++;
	}
	close(ready[0]);
	usleep(300000);
	/* ... and still be at it when the signal is sent */
	for (int i = 0; load_ok && i < FLOODERS; i++) {
		if (waitpid(kids[i], NULL, WNOHANG) != 0) {
			kids[i] = -1;
			load_ok = false;
		}
	}
	if (!load_ok)
		fprintf(stderr, "the flood could not be set up: the signal test would prove nothing\n");
	else {
		kill(agent, SIGTERM);
		ret = reap_agent(2000);
	}
	for (int i = 0; i < FLOODERS; i++) {
		if (kids[i] > 0) {
			kill(kids[i], SIGKILL);
			waitpid(kids[i], NULL, 0);
		}
	}
	return ret;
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

	agent_log_fd = mkstemp(agent_log);
	if (agent_log_fd < 0)
		return fail("no temporary file");
	agent = fork();
	if (agent == 0) {
		if (dup2(agent_log_fd, STDERR_FILENO) < 0)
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
		if (waitpid(agent, NULL, WNOHANG) == agent) {
			agent = -1; /* already reaped: nothing left to stop */
			return fail("the agent exited before listening");
		}
		if (tries == 200)
			return fail("the agent does not listen"); /* still running: fail() stops it */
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
		fprintf(stderr, "%u ACK received for %u NOTIFY sent in one burst\n", acks, BURST);
		return fail("missing replies");
	}
	if (stop_under_flood(&sa) != 0)
		return fail("no flood, or SIGTERM under the flood did not stop the agent cleanly within 2 s");
	drop_agent_log();
	printf("pipeline: %u NOTIFY in one burst, %u ACK; SIGTERM handled under flood\n", BURST, acks);
	return 0;
}
