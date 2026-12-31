/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bridge.h"
#include "log.h"

/* aspeed-irot queues four requests; leave room for local requesters */
#define MAX_IN_FLIGHT	3

/* Requesters that can have a request waiting while that many are in flight */
#define MAX_WAITING	4

/*
 * A socket is kept at least this long after its request was sent. While it is
 * open the kernel does not reuse its MCTP tag, so a late response cannot be
 * taken for the answer to a newer request. The kernel itself forgets an
 * unanswered tag after 6 s.
 */
#define TAG_LIFETIME_MS	6000

struct request {
	bool used;
	bool expired;			/* Timed out: discard the response */
	int fd;				/* Own socket: only gets this response */
	uint32_t seq;
	int64_t sent;
	int reply_fd;
	struct sockaddr_mctp peer;
};

struct waiting {
	void *buf;			/* NULL: unused */
	size_t len;
	int reply_fd;
	struct sockaddr_mctp peer;
};

static struct {
	uint8_t eid;
	int timeout_ms;
	uint32_t seq;
	struct request req[BRIDGE_MAX_FDS];
	struct waiting waiting[MAX_WAITING];	/* Oldest first */

	bool have_last;
	uint8_t last_eid;		/* Last requester, for the log */
} b;

static uint8_t rsp[MCTP_MSG_MAX];

void bridge_init(uint8_t irot_eid, int timeout_ms)
{
	memset(&b, 0, sizeof(b));
	b.eid = irot_eid;
	b.timeout_ms = timeout_ms;
}

static void release(struct request *r)
{
	close(r->fd);
	r->used = false;
}

static int64_t deadline(const struct request *r)
{
	if (r->expired && b.timeout_ms < TAG_LIFETIME_MS)
		return r->sent + TAG_LIFETIME_MS;
	return r->sent + b.timeout_ms;
}

void bridge_stop(void)
{
	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		if (!b.req[i].used)
			continue;
		if (!b.req[i].expired)
			log_warn("dropping a request in flight from EID %u",
				 b.req[i].peer.smctp_addr.s_addr);
		release(&b.req[i]);
	}
	for (int i = 0; i < MAX_WAITING; i++) {
		free(b.waiting[i].buf);
		b.waiting[i].buf = NULL;
	}
}

static bool ready(void)
{
	int used = 0, active = 0;

	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		used += b.req[i].used;
		active += b.req[i].used && !b.req[i].expired;
	}
	return used < BRIDGE_MAX_FDS && active < MAX_IN_FLIGHT;
}

int bridge_pollfds(struct pollfd pfd[BRIDGE_MAX_FDS])
{
	int n = 0;

	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		if (b.req[i].used)
			pfd[n++] = (struct pollfd){ .fd = b.req[i].fd, .events = POLLIN };
	}
	return n;
}

int bridge_timeout(void)
{
	int64_t next = -1, left;

	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		if (b.req[i].used && (next < 0 || deadline(&b.req[i]) < next))
			next = deadline(&b.req[i]);
	}
	if (next < 0)
		return -1;
	left = next - now_ms();
	return left > 0 ? (int)left : 0;
}

static void forward(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len)
{
	struct sockaddr_mctp addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = MCTP_NET_ANY,
		.smctp_addr.s_addr = b.eid,
		.smctp_type = peer->smctp_type,
		.smctp_tag = MCTP_TAG_OWNER,
	};
	uint8_t src = peer->smctp_addr.s_addr;
	struct request *r = b.req;

	while (r < &b.req[BRIDGE_MAX_FDS] && r->used)
		r++;
	if (r == &b.req[BRIDGE_MAX_FDS])
		return;		/* Not reached: callers check ready() */

	if (b.have_last && b.last_eid != src)
		log_info("requester changed from EID %u to EID %u; the iRoT keeps one SPDM connection",
			 b.last_eid, src);
	b.have_last = true;
	b.last_eid = src;

	r->fd = socket(AF_MCTP, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (r->fd < 0) {
		log_err("MCTP socket: %s", strerror(errno));
		return;
	}
	if (sendto(r->fd, buf, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		log_err("cannot reach the iRoT at EID %u: %s", b.eid, strerror(errno));
		close(r->fd);
		return;
	}

	r->used = true;
	r->expired = false;
	r->seq = b.seq++;
	r->sent = now_ms();
	r->reply_fd = fd;
	r->peer = *peer;
	log_dbg("EID %u -> iRoT: type %u, %zu bytes", src, peer->smctp_type, len);
}

static void remove_waiting(int i)
{
	free(b.waiting[i].buf);
	memmove(&b.waiting[i], &b.waiting[i + 1], (MAX_WAITING - 1 - i) * sizeof(b.waiting[0]));
	b.waiting[MAX_WAITING - 1].buf = NULL;
}

static void wait_for_room(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len)
{
	static unsigned int dropped;
	struct waiting *w;
	int i;

	for (i = 0; i < MAX_WAITING && b.waiting[i].buf; i++) {
		if (b.waiting[i].peer.smctp_addr.s_addr == peer->smctp_addr.s_addr &&
		    b.waiting[i].peer.smctp_network == peer->smctp_network) {
			remove_waiting(i);
			i--;
		}
	}

	w = &b.waiting[i];
	if (i == MAX_WAITING || !(w->buf = malloc(len))) {
		if (log_sparse(&dropped))
			log_warn("busy, dropping a request from EID %u (%u so far)",
				 peer->smctp_addr.s_addr, dropped);
		return;
	}
	memcpy(w->buf, buf, len);
	w->len = len;
	w->reply_fd = fd;
	w->peer = *peer;
}

void bridge_request(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len)
{
	if (peer->smctp_addr.s_addr == b.eid) {
		log_dbg("ignoring a request from the iRoT itself (EID %u)", b.eid);
		return;
	}

	if (ready())
		forward(fd, peer, buf, len);
	else
		wait_for_room(fd, peer, buf, len);
}

/* Returns true if a response arrived, whether or not it was still wanted */
static bool relay_response(struct request *r)
{
	struct sockaddr_mctp from;
	socklen_t alen = sizeof(from);
	ssize_t len;

	len = recvfrom(r->fd, rsp, sizeof(rsp), MSG_TRUNC, (struct sockaddr *)&from, &alen);
	if (len < 0) {
		if (errno != EAGAIN && errno != EINTR)
			log_err("receive from the iRoT: %s", strerror(errno));
		return false;
	}

	if (len == 0 || (size_t)len > sizeof(rsp) || from.smctp_addr.s_addr != b.eid ||
	    from.smctp_type != r->peer.smctp_type || (from.smctp_tag & MCTP_TAG_OWNER)) {
		log_warn("unexpected message from EID %u: type %u, %zd bytes",
			 from.smctp_addr.s_addr, from.smctp_type, len);
		return false;
	}

	log_dbg("iRoT -> EID %u: type %u, %zd bytes, %lld ms%s", r->peer.smctp_addr.s_addr,
		from.smctp_type, len, (long long)(now_ms() - r->sent),
		r->expired ? ", too late" : "");
	if (!r->expired)
		mctp_reply(r->reply_fd, &r->peer, from.smctp_type, rsp, len);
	return true;
}

void bridge_poll(void)
{
	static unsigned int timeouts;
	int64_t now;

	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		uint32_t seq = b.req[i].seq;

		if (!b.req[i].used || !relay_response(&b.req[i]))
			continue;
		release(&b.req[i]);
		/*
		 * The iRoT works in order, so it has dropped whatever is older. An
		 * older response may already wait in its socket, though: relay it.
		 */
		for (int j = 0; j < BRIDGE_MAX_FDS; j++) {
			if (b.req[j].used && (int32_t)(b.req[j].seq - seq) < 0) {
				relay_response(&b.req[j]);
				release(&b.req[j]);
			}
		}
	}

	now = now_ms();
	for (int i = 0; i < BRIDGE_MAX_FDS; i++) {
		struct request *r = &b.req[i];

		if (!r->used || now < deadline(r))
			continue;
		if (!r->expired) {
			if (log_sparse(&timeouts))
				log_warn("no response from the iRoT within %d ms (%u so far)",
					 b.timeout_ms, timeouts);
			r->expired = true;
		}
		if (now >= deadline(r))
			release(r);
	}

	while (b.waiting[0].buf && ready()) {
		struct waiting *w = &b.waiting[0];

		forward(w->reply_fd, &w->peer, w->buf, w->len);
		remove_waiting(0);
	}
}
