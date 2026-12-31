/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

/*
 * spdm-rspd: SPDM responder daemon for the AST2700's CA35 Linux.
 *
 * Listens for SPDM over MCTP (message types 5 and 6) and serves requests in one
 * of two modes, which can be switched while it runs:
 *   bridge      forward them to aspeed-irot on the SSP, over MCTP over IPC
 *   standalone  answer them here, with libspdm and Caliptra
 */

#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "bridge.h"
#include "cptra_ipc.h"
#include "log.h"
#include "mctp.h"
#include "standalone.h"

#define DEFAULT_CTL_PATH	"/run/spdm-rspd.sock"
#define DEFAULT_IROT_EID	10
/* Just below the 6 s after which the kernel forgets an unanswered MCTP tag */
#define DEFAULT_TIMEOUT_MS	5500

enum mode { MODE_BRIDGE, MODE_STANDALONE };
static const char *const mode_name[] = { "bridge", "standalone" };

static struct {
	enum mode mode;
	uint8_t eid;			/* Local EID to listen on, 0 for any */
	uint8_t irot_eid;
	int timeout_ms;
	const char *mbox;
	const char *ctl_path;
} opt = {
	.mode = MODE_BRIDGE,
	.eid = MCTP_ADDR_ANY,
	.irot_eid = DEFAULT_IROT_EID,
	.timeout_ms = DEFAULT_TIMEOUT_MS,
	.mbox = CPTRA_IPC_DEFAULT_DEV,
	.ctl_path = DEFAULT_CTL_PATH,
};

static volatile sig_atomic_t quit;
static uint64_t requests;

static void on_signal(int sig)
{
	quit = 1;
}

static int parse_mode(const char *name, enum mode *mode)
{
	for (int i = 0; i < 2; i++) {
		if (!strcmp(name, mode_name[i])) {
			*mode = i;
			return 0;
		}
	}
	return -EINVAL;
}

static int start_mode(enum mode mode)
{
	int ret = 0;

	if (mode == MODE_BRIDGE) {
		bridge_init(opt.irot_eid, opt.timeout_ms);
	} else {
		ret = cptra_ipc_open(opt.mbox);
		if (!ret)
			ret = standalone_start();
		if (ret)
			cptra_ipc_close();
	}
	if (!ret)
		log_info("%s mode", mode_name[mode]);
	return ret;
}

static void stop_mode(enum mode mode)
{
	if (mode == MODE_BRIDGE) {
		bridge_stop();
	} else {
		standalone_stop();
		cptra_ipc_close();
	}
}

/* Start the new mode first, so that a failure leaves the old one running */
static int switch_mode(enum mode mode)
{
	int ret;

	if (mode == opt.mode)
		return 0;
	ret = start_mode(mode);
	if (ret)
		return ret;
	stop_mode(opt.mode);
	opt.mode = mode;
	return 0;
}

/* --------------------------------------------------------- control socket */

static int ctl_address(struct sockaddr_un *addr)
{
	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	if (strlen(opt.ctl_path) >= sizeof(addr->sun_path))
		return -ENAMETOOLONG;
	strcpy(addr->sun_path, opt.ctl_path);
	return 0;
}

static int ctl_listen(void)
{
	struct sockaddr_un addr;
	mode_t mask;
	int fd, ret;

	ret = ctl_address(&addr);
	if (ret)
		return ret;
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	/* A socket that accepts connections belongs to a running instance */
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
		close(fd);
		return -EADDRINUSE;
	}
	close(fd);
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	unlink(opt.ctl_path);
	mask = umask(0177);
	ret = bind(fd, (struct sockaddr *)&addr, sizeof(addr)) || listen(fd, 4) ? -errno : 0;
	umask(mask);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static void ctl_serve(int listen_fd)
{
	const struct timeval tv = { .tv_usec = 200000 };
	char cmd[32], reply[160];
	enum mode mode;
	ssize_t len;
	int fd, ret;

	fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd < 0)
		return;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	len = recv(fd, cmd, sizeof(cmd) - 1, 0);
	if (len <= 0) {
		close(fd);
		return;
	}
	cmd[len] = '\0';

	if (!strcmp(cmd, "status")) {
		snprintf(reply, sizeof(reply), "mode: %s\nrequests: %llu", mode_name[opt.mode],
			 (unsigned long long)requests);
	} else if (!parse_mode(cmd, &mode)) {
		ret = switch_mode(mode);
		if (ret)
			snprintf(reply, sizeof(reply), "error: cannot start %s mode (%s), still in %s mode",
				 mode_name[mode], strerror(-ret), mode_name[opt.mode]);
		else
			snprintf(reply, sizeof(reply), "mode: %s", mode_name[opt.mode]);
	} else {
		snprintf(reply, sizeof(reply), "error: unknown command");
	}

	send(fd, reply, strlen(reply), MSG_NOSIGNAL);
	close(fd);
}

static int ctl_client(const char *cmd)
{
	struct sockaddr_un addr;
	char reply[256];
	ssize_t len;
	int fd;

	if (ctl_address(&addr))
		return 1;
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
		fprintf(stderr, "cannot connect to %s: %s\n", opt.ctl_path, strerror(errno));
		return 1;
	}
	if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) < 0 ||
	    (len = recv(fd, reply, sizeof(reply) - 1, 0)) <= 0) {
		fprintf(stderr, "no reply from spdm-rspd\n");
		return 1;
	}
	reply[len] = '\0';
	close(fd);
	printf("%s\n", reply);
	return strncmp(reply, "error", 5) ? 0 : 1;
}

/* -------------------------------------------------------------- main loop */

static void serve_request(int fd)
{
	static uint8_t buf[MCTP_MSG_MAX];
	struct sockaddr_mctp peer;
	ssize_t len;

	len = mctp_recv_request(fd, buf, sizeof(buf), &peer);
	if (len < 0) {
		if (len != -EAGAIN && len != -EINTR)
			log_dbg("ignoring a message: %s", strerror((int)-len));
		return;
	}

	requests++;
	if (opt.mode == MODE_BRIDGE)
		bridge_request(fd, &peer, buf, len);
	else
		standalone_request(fd, &peer, buf, len);
}

static int run(int ctl, const int spdm[2])
{
	sigset_t block, orig;

	/* Signals are only taken inside ppoll(), so none can be missed */
	sigemptyset(&block);
	sigaddset(&block, SIGTERM);
	sigaddset(&block, SIGINT);
	sigprocmask(SIG_BLOCK, &block, &orig);

	while (!quit) {
		bool bridge = opt.mode == MODE_BRIDGE;
		struct pollfd pfd[3 + BRIDGE_MAX_FDS] = {
			{ .fd = ctl, .events = POLLIN },
			{ .fd = spdm[0], .events = POLLIN },
			{ .fd = spdm[1], .events = POLLIN },
		};
		int nfds = 3 + (bridge ? bridge_pollfds(&pfd[3]) : 0);
		int ms = bridge ? bridge_timeout() : standalone_timeout();
		struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };

		if (ppoll(pfd, nfds, ms < 0 ? NULL : &ts, &orig) < 0) {
			if (errno == EINTR)
				continue;
			log_err("poll: %s", strerror(errno));
			return 1;
		}

		if (bridge)
			bridge_poll();
		else
			standalone_poll();

		if (pfd[1].revents)
			serve_request(spdm[0]);
		if (pfd[2].revents)
			serve_request(spdm[1]);

		if (pfd[0].revents)
			ctl_serve(ctl);
	}

	log_info("stopping");
	return 0;
}

static void usage(FILE *f)
{
	fprintf(f,
		"spdm-rspd " SPDM_RSPD_VERSION " - SPDM responder for AST2700 Linux\n"
		"\n"
		"usage: spdm-rspd [options]                       run the daemon\n"
		"       spdm-rspd [-s PATH] ctl status            show the mode\n"
		"       spdm-rspd [-s PATH] ctl bridge|standalone switch the running daemon\n"
		"\n"
		"  -m, --mode MODE        bridge (default): forward requests to aspeed-irot\n"
		"                         standalone: answer them with libspdm and Caliptra\n"
		"  -e, --eid EID          local EID to serve (default: any). Needed when another\n"
		"                         program, such as spdmd, listens on any EID\n"
		"  -i, --irot-eid EID     aspeed-irot's EID, for bridge mode (default: %d)\n"
		"  -t, --timeout MS       wait for aspeed-irot, for bridge mode (default: %d)\n"
		"  -d, --mbox DEV         Caliptra IPC device, for standalone mode\n"
		"                         (default: %s)\n"
		"  -s, --socket PATH      control socket (default: %s)\n"
		"  -v, --verbose          log every message\n"
		"  -h, --help             show this help\n",
		DEFAULT_IROT_EID, DEFAULT_TIMEOUT_MS, CPTRA_IPC_DEFAULT_DEV, DEFAULT_CTL_PATH);
}

static int parse_number(const char *text, long min, long max, long *value)
{
	char *end;

	errno = 0;
	*value = strtol(text, &end, 0);
	return errno || end == text || *end || *value < min || *value > max ? -EINVAL : 0;
}

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "mode", required_argument, NULL, 'm' },
		{ "eid", required_argument, NULL, 'e' },
		{ "irot-eid", required_argument, NULL, 'i' },
		{ "timeout", required_argument, NULL, 't' },
		{ "mbox", required_argument, NULL, 'd' },
		{ "socket", required_argument, NULL, 's' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ 0 },
	};
	const struct sigaction sa = { .sa_handler = on_signal };
	static const uint8_t types[2] = { MCTP_TYPE_SPDM, MCTP_TYPE_SECURED_SPDM };
	int spdm[2] = { -1, -1 };
	int c, ctl, ret;
	long n;

	while ((c = getopt_long(argc, argv, "m:e:i:t:d:s:vh", longopts, NULL)) != -1) {
		bool bad = false;

		switch (c) {
		case 'm':
			bad = parse_mode(optarg, &opt.mode);
			break;
		case 'e':
			bad = parse_number(optarg, 8, 254, &n);
			opt.eid = n;
			break;
		case 'i':
			bad = parse_number(optarg, 8, 254, &n);
			opt.irot_eid = n;
			break;
		case 't':
			bad = parse_number(optarg, 100, 60000, &n);
			opt.timeout_ms = n;
			break;
		case 'd':
			opt.mbox = optarg;
			break;
		case 's':
			opt.ctl_path = optarg;
			break;
		case 'v':
			log_level = LOG_DEBUG;
			break;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 2;
		}
		if (bad) {
			fprintf(stderr, "invalid value for -%c: %s\n", c, optarg);
			return 2;
		}
	}

	if (argc - optind == 2 && !strcmp(argv[optind], "ctl"))
		return ctl_client(argv[optind + 1]);
	if (argc != optind) {
		usage(stderr);
		return 2;
	}
	if (opt.eid == opt.irot_eid) {
		fprintf(stderr, "the local EID and aspeed-irot's EID must differ\n");
		return 2;
	}

	/* The built-in configuration path is one of the build machine */
	OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	ctl = ctl_listen();
	if (ctl < 0) {
		log_err("control socket %s: %s", opt.ctl_path, strerror(-ctl));
		return 1;
	}

	ret = 1;
	for (int i = 0; i < 2; i++) {
		spdm[i] = mctp_listen(opt.eid, types[i]);
		if (spdm[i] < 0) {
			log_err("cannot listen for MCTP type %u: %s%s", types[i], strerror(-spdm[i]),
				spdm[i] == -EADDRINUSE && opt.eid == MCTP_ADDR_ANY ?
				"; choose a local EID with --eid" : "");
			goto out;
		}
	}

	if (start_mode(opt.mode))
		goto out;
	ret = run(ctl, spdm);
	stop_mode(opt.mode);
out:
	for (int i = 0; i < 2; i++) {
		if (spdm[i] >= 0)
			close(spdm[i]);
	}
	close(ctl);
	unlink(opt.ctl_path);
	return ret;
}
