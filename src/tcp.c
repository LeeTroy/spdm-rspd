/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "log.h"
#include "mctp.h"
#include "tcp.h"

/* Binding header: payload length (2 bytes, little endian), version, type */
#define HDR_SIZE		4
#define BINDING_VERSION		0x01

/* Message types besides SPDM_TYPE_*. The errors are followed by a disconnect. */
#define TYPE_ROLE_INQUIRY	0xBF
#define TYPE_ERR_TOO_LARGE	0xC0
#define TYPE_ERR_VERSION	0xC1
#define TYPE_ERR_NOT_REQUESTER	0xC2
#define TYPE_ERR_FIRST		0xC0

/* A message that was begun has to be complete after this time */
#define STALL_MS		10000
/* After an error message, wait for the client to read it and to close */
#define LINGER_MS		1000

/*
 * Time a client may keep the responder busy. A client can use BUDGET_MAX_MS at
 * once, enough for an ordinary attestation, but only half of the time in the
 * long run. The budget is not reset by connecting again.
 */
#define BUDGET_MAX_MS		10000
#define BUDGET_REFILL_DIV	2

enum state {
	FREE,		/* No client */
	READING,	/* Waiting for a request */
	BUSY,		/* A request is being processed */
	LINGERING,	/* Error message sent */
	DEAD,		/* To be closed by tcp_poll(), which is not inside a request */
};

static struct {
	int listen_fd;
	const char *where;
	const struct tcp_ops *ops;

	enum state state;
	int fd;
	uint32_t id;
	char name[80];
	int64_t since;		/* When the state, or a message in READING, began */
	uint8_t buf[HDR_SIZE + TCP_MSG_MAX];
	size_t have;

	int64_t budget, budget_time;
} t = { .listen_fd = -1, .fd = -1 };

/* --------------------------------------------------------------- listening */

static int parse_address(const char *where, struct sockaddr_storage *ss, socklen_t *len)
{
	struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;
	struct sockaddr_in *in = (struct sockaddr_in *)ss;
	const char *host = where, *port = NULL, *end;
	char text[INET6_ADDRSTRLEN + IF_NAMESIZE + 1], *num_end, *scope;
	size_t host_len = strlen(where);
	long n = TCP_DEFAULT_PORT;

	if (*where == '[') {
		end = strchr(where, ']');
		if (!end || (end[1] && end[1] != ':'))
			return -EINVAL;
		host = where + 1;
		host_len = end - host;
		port = end[1] ? end + 2 : NULL;
	} else if (strchr(where, ':') && strchr(where, ':') == strrchr(where, ':')) {
		host_len = strchr(where, ':') - where;
		port = where + host_len + 1;
	}
	if (port) {
		n = strtol(port, &num_end, 10);
		if (*port < '0' || *port > '9' || *num_end || n < 1 || n > 65535)
			return -EINVAL;
	}
	if (host_len >= sizeof(text))
		return -EINVAL;
	memcpy(text, host, host_len);
	text[host_len] = '\0';

	memset(ss, 0, sizeof(*ss));
	if (*where != '[' && inet_pton(AF_INET, text, &in->sin_addr) == 1) {
		in->sin_family = AF_INET;
		in->sin_port = htons(n);
		*len = sizeof(*in);
		return 0;
	}

	/* A link-local address needs an interface: fe80::1%eth0 */
	scope = strchr(text, '%');
	if (scope) {
		*scope++ = '\0';
		in6->sin6_scope_id = if_nametoindex(scope);
		if (!in6->sin6_scope_id)
			return -ENODEV;
	}
	if (inet_pton(AF_INET6, text, &in6->sin6_addr) != 1)
		return -EINVAL;
	in6->sin6_family = AF_INET6;
	in6->sin6_port = htons(n);
	*len = sizeof(*in6);
	return 0;
}

int tcp_open(const char *where, const struct tcp_ops *ops)
{
	static const int on = 1, off;
	struct sockaddr_storage ss;
	socklen_t len;
	int fd, ret;

	ret = parse_address(where, &ss, &len);
	if (ret)
		return ret;
	fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	/* The address may not be assigned yet, for example when DHCP is slow */
	setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &on, sizeof(on));
	/* "::" also accepts IPv4 */
	if (ss.ss_family == AF_INET6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

	if (bind(fd, (struct sockaddr *)&ss, len) || listen(fd, 4)) {
		ret = -errno;
		close(fd);
		return ret;
	}

	t.listen_fd = fd;
	t.where = where;
	t.ops = ops;
	t.budget = BUDGET_MAX_MS;
	t.budget_time = now_ms();
	log_info("listening for SPDM over TCP on %s, port %d", where,
		 ntohs(ss.ss_family == AF_INET ? ((struct sockaddr_in *)&ss)->sin_port :
						 ((struct sockaddr_in6 *)&ss)->sin6_port));
	return 0;
}

void tcp_close(void)
{
	tcp_disconnect();
	if (t.listen_fd >= 0)
		close(t.listen_fd);
	t.listen_fd = -1;
}

/* ------------------------------------------------------------------ budget */

static int64_t budget(void)
{
	int64_t now = now_ms(), add = (now - t.budget_time) / BUDGET_REFILL_DIV;

	if (add > 0) {
		t.budget_time += add * BUDGET_REFILL_DIV;
		t.budget += add;
		if (t.budget > BUDGET_MAX_MS)
			t.budget = BUDGET_MAX_MS;
	}
	return t.budget;
}

static void charge(void)
{
	static unsigned int count;

	budget();
	t.budget -= now_ms() - t.since;
	if (t.budget <= 0 && log_sparse(&count))
		log_warn("%s: too many expensive requests, slowing down (%u so far)",
			 t.name, count);
}

/* ------------------------------------------------------------------ client */

static void set_state(enum state state)
{
	t.state = state;
	t.since = now_ms();
	t.have = 0;
}

void tcp_disconnect(void)
{
	if (t.state == FREE)
		return;
	log_dbg("%s: disconnected", t.name);
	close(t.fd);
	t.fd = -1;
	set_state(FREE);
	t.ops->closed();
}

void tcp_drop(void)
{
	if (t.state != FREE)
		set_state(DEAD);
}

static int send_message(uint8_t type, const void *buf, size_t len)
{
	uint8_t hdr[HDR_SIZE] = { len & 0xff, len >> 8, BINDING_VERSION, type };
	struct iovec iov[2] = {
		{ .iov_base = hdr, .iov_len = sizeof(hdr) },
		{ .iov_base = (void *)buf, .iov_len = len },
	};
	struct msghdr msg = { .msg_iov = iov, .msg_iovlen = 2 };
	ssize_t ret;

	if (len > UINT16_MAX)
		return -EMSGSIZE;
	ret = sendmsg(t.fd, &msg, MSG_NOSIGNAL);
	if (ret < 0)
		return -errno;
	/* One response fits in the socket buffer, unless the client does not read */
	return (size_t)ret == sizeof(hdr) + len ? 0 : -ENOBUFS;
}

int tcp_reply(const struct peer *peer, uint8_t type, const void *buf, size_t len)
{
	int ret;

	if (t.state != BUSY || peer->tcp_id != t.id)
		return -ENOTCONN;
	charge();
	ret = send_message(type, buf, len);
	if (ret)
		log_dbg("%s: reply failed: %s", t.name, strerror(-ret));
	set_state(ret ? DEAD : READING);
	return ret;
}

void tcp_no_reply(const struct peer *peer)
{
	if (t.state != BUSY || peer->tcp_id != t.id)
		return;
	charge();
	set_state(DEAD);
}

static void protocol_error(uint8_t type, const char *what)
{
	static unsigned int count;

	if (log_sparse(&count))
		log_warn("%s: %s (%u bad messages so far)", t.name, what, count);
	if (!type || send_message(type, NULL, 0)) {
		set_state(DEAD);
		return;
	}
	shutdown(t.fd, SHUT_WR);
	set_state(LINGERING);
}

/* Returns the payload length, or 0 if the message cannot be accepted */
static size_t check_header(void)
{
	size_t len = t.buf[0] | t.buf[1] << 8;
	uint8_t type = t.buf[3];

	if (t.buf[2] != BINDING_VERSION)
		protocol_error(TYPE_ERR_VERSION, "unsupported TCP binding version");
	else if (type == TYPE_ROLE_INQUIRY)
		protocol_error(TYPE_ERR_NOT_REQUESTER, "Role-Inquiry, but this is a responder only");
	else if (type >= TYPE_ERR_FIRST)
		protocol_error(0, "the client reported an error");
	else if (type != SPDM_TYPE_CLEAR && type != SPDM_TYPE_SECURED)
		protocol_error(0, "unknown message type");
	else if (len > TCP_MSG_MAX)
		protocol_error(TYPE_ERR_TOO_LARGE, "message too large");
	else if (!len)
		protocol_error(0, "empty message");
	else
		return len;
	return 0;
}

/* Read up to the end of one message and process it */
static void client_read(void)
{
	struct peer peer = { .tcp = true };
	size_t want = HDR_SIZE, len;
	ssize_t ret;

	if (t.have >= HDR_SIZE)
		want += t.buf[0] | t.buf[1] << 8;

	while (t.have < want) {
		ret = recv(t.fd, t.buf + t.have, want - t.have, 0);
		if (ret < 0 && (errno == EAGAIN || errno == EINTR))
			return;
		if (ret <= 0) {
			set_state(DEAD);
			return;
		}
		if (!t.have)
			t.since = now_ms();
		t.have += ret;
		if (t.have == HDR_SIZE) {
			len = check_header();
			if (!len)
				return;
			want += len;
		}
	}

	peer.type = t.buf[3];
	peer.tcp_id = t.id;
	snprintf(peer.name, sizeof(peer.name), "%s", t.name);
	set_state(BUSY);
	t.ops->request(&peer, t.buf + HDR_SIZE, want - HDR_SIZE);
}

/* Discard input, so that closing does not reset the connection and lose our error */
static void client_drain(void)
{
	ssize_t ret;

	do {
		ret = recv(t.fd, t.buf, sizeof(t.buf), 0);
	} while (ret > 0);
	if (ret == 0 || (errno != EAGAIN && errno != EINTR))
		set_state(DEAD);
}

static bool client_gone(void)
{
	uint8_t c;

	return t.state == LINGERING || t.state == DEAD ||
	       recv(t.fd, &c, 1, MSG_PEEK) == 0;
}

static void accept_client(void)
{
	static const int on = 1;
	static unsigned int refused;
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	char host[INET6_ADDRSTRLEN] = "?";
	int fd;

	fd = accept4(t.listen_fd, (struct sockaddr *)&ss, &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (fd < 0)
		return;

	/* Do not let a client that has left block the next one */
	if (t.state != FREE && client_gone())
		tcp_disconnect();
	if (t.state != FREE) {
		if (log_sparse(&refused))
			log_warn("busy with %s, refusing another TCP client (%u so far)",
				 t.name, refused);
		close(fd);
		return;
	}

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
	if (ss.ss_family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)&ss;

		inet_ntop(AF_INET, &in->sin_addr, host, sizeof(host));
		snprintf(t.name, sizeof(t.name), "%s:%u", host, ntohs(in->sin_port));
	} else {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;

		inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
		snprintf(t.name, sizeof(t.name), "[%s]:%u", host, ntohs(in6->sin6_port));
	}
	t.fd = fd;
	t.id++;
	set_state(READING);
	log_dbg("%s: connected", t.name);
}

/* --------------------------------------------------------------- main loop */

/* Also true while a message is incomplete: only new requests have to wait */
static bool may_read(void)
{
	return t.state == READING && (t.have || budget() > 0);
}

void tcp_pollfds(struct pollfd pfd[TCP_MAX_FDS])
{
	pfd[0] = (struct pollfd){ .fd = t.listen_fd, .events = POLLIN };
	pfd[1] = (struct pollfd){ .fd = t.fd };
	if (may_read() || t.state == LINGERING)
		pfd[1].events = POLLIN;
}

/* When the current state times out, -1 for never */
static int64_t deadline(void)
{
	switch (t.state) {
	case READING:
		return t.since + (t.have ? STALL_MS : t.ops->idle_ms());
	case LINGERING:
		return t.since + LINGER_MS;
	case DEAD:
		return t.since;
	default:
		return -1;
	}
}

int tcp_timeout(void)
{
	int64_t next = deadline(), now = now_ms(), resume;

	if (t.state == READING && !may_read()) {
		resume = now + (1 - t.budget) * BUDGET_REFILL_DIV;
		if (resume < next)
			next = resume;
	}
	if (next < 0)
		return -1;
	return next > now ? (int)(next - now) : 0;
}

void tcp_poll(const struct pollfd pfd[TCP_MAX_FDS])
{
	/* The client may have been closed since poll() */
	if (t.state != FREE && pfd[1].fd == t.fd && pfd[1].revents) {
		if (t.state == LINGERING)
			client_drain();
		else if (may_read())
			client_read();
		else if (pfd[1].revents & (POLLHUP | POLLERR))
			set_state(DEAD);
	}

	if (t.state != FREE && deadline() >= 0 && now_ms() >= deadline()) {
		if (t.state == READING)
			log_info("%s: %s, disconnecting", t.name,
				 t.have ? "incomplete message" : "idle for too long");
		tcp_disconnect();
	}

	if (pfd[0].revents)
		accept_client();
}

void tcp_status(char *buf, size_t size)
{
	if (t.listen_fd < 0)
		snprintf(buf, size, "off");
	else
		snprintf(buf, size, "%s, client: %s", t.where, t.state == FREE ? "none" : t.name);
}
