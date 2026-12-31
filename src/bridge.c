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
#include "mctp.h"

#define SPDM_ERROR			0x7F
#define SPDM_GET_VERSION		0x84
#define SPDM_KEY_EXCHANGE		0xE4
#define SPDM_PSK_EXCHANGE		0xE6
#define SPDM_ERR_UNEXPECTED_REQUEST	0x04
#define SPDM_ERR_UNSUPPORTED_REQUEST	0x07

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
	struct peer peer;
};

struct waiting {
	void *buf;			/* NULL: unused */
	size_t len;
	struct peer peer;
};

static struct {
	uint8_t eid;
	int timeout_ms;
	uint32_t seq;
	struct request req[BRIDGE_MAX_FDS];
	struct waiting waiting[MAX_WAITING];	/* Oldest first */

	bool have_last;
	struct peer last;		/* Last requester, for the log */
	uint32_t tcp_id;		/* TCP connection that sent GET_VERSION */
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
			log_warn("dropping a request in flight from %s", b.req[i].peer.name);
		if (!b.req[i].expired)
			peer_no_reply(&b.req[i].peer);
		release(&b.req[i]);
	}
	for (int i = 0; i < MAX_WAITING; i++) {
		if (b.waiting[i].buf)
			peer_no_reply(&b.waiting[i].peer);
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

static void forward(const struct peer *peer, const void *buf, size_t len)
{
	struct sockaddr_mctp addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = MCTP_NET_ANY,
		.smctp_addr.s_addr = b.eid,
		.smctp_type = peer->type,
		.smctp_tag = MCTP_TAG_OWNER,
	};
	static unsigned int changes;
	struct request *r = b.req;

	while (r < &b.req[BRIDGE_MAX_FDS] && r->used)
		r++;
	if (r == &b.req[BRIDGE_MAX_FDS])
		return;		/* Not reached: callers check ready() */

	if (b.have_last && !peer_same(&b.last, peer) && log_sparse(&changes))
		log_info("requester changed from %s to %s; the iRoT keeps one SPDM connection (%u so far)",
			 b.last.name, peer->name, changes);
	b.have_last = true;
	b.last = *peer;

	r->fd = socket(AF_MCTP, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (r->fd < 0) {
		log_err("MCTP socket: %s", strerror(errno));
		peer_no_reply(peer);
		return;
	}
	if (sendto(r->fd, buf, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		log_err("cannot reach the iRoT at EID %u: %s", b.eid, strerror(errno));
		close(r->fd);
		peer_no_reply(peer);
		return;
	}

	r->used = true;
	r->expired = false;
	r->seq = b.seq++;
	r->sent = now_ms();
	r->peer = *peer;
	log_dbg("%s -> iRoT: type %u, %zu bytes", peer->name, peer->type, len);
}

static void remove_waiting(int i)
{
	free(b.waiting[i].buf);
	memmove(&b.waiting[i], &b.waiting[i + 1], (MAX_WAITING - 1 - i) * sizeof(b.waiting[0]));
	b.waiting[MAX_WAITING - 1].buf = NULL;
}

static void wait_for_room(const struct peer *peer, const void *buf, size_t len)
{
	static unsigned int dropped;
	struct waiting *w;
	int i;

	for (i = 0; i < MAX_WAITING && b.waiting[i].buf; i++) {
		if (peer_same(&b.waiting[i].peer, peer)) {
			remove_waiting(i);
			i--;
		}
	}

	w = &b.waiting[i];
	if (i == MAX_WAITING || !(w->buf = malloc(len))) {
		if (log_sparse(&dropped))
			log_warn("busy, dropping a request from %s (%u so far)",
				 peer->name, dropped);
		peer_no_reply(peer);
		return;
	}
	memcpy(w->buf, buf, len);
	w->len = len;
	w->peer = *peer;
}

static void reply_error(const struct peer *peer, const uint8_t *req, uint8_t code)
{
	const uint8_t rsp[4] = { req[0], SPDM_ERROR, code,
				 code == SPDM_ERR_UNSUPPORTED_REQUEST ? req[1] : 0 };

	peer_reply(peer, SPDM_TYPE_CLEAR, rsp, sizeof(rsp));
}

/* Returns false if the message was dealt with here */
static bool check_tcp_request(const struct peer *peer, const uint8_t *req, size_t len)
{
	if (peer->type != SPDM_TYPE_CLEAR || len < 4) {
		peer_no_reply(peer);
		return false;
	}

	/*
	 * A TCP connection starts a new SPDM connection. The iRoT does not know
	 * about it, so keep the client from carrying on with somebody else's.
	 */
	if (req[1] == SPDM_GET_VERSION) {
		b.tcp_id = peer->tcp_id;
	} else if (b.tcp_id != peer->tcp_id) {
		reply_error(peer, req, SPDM_ERR_UNEXPECTED_REQUEST);
		return false;
	}

	if (req[1] == SPDM_KEY_EXCHANGE || req[1] == SPDM_PSK_EXCHANGE) {
		log_dbg("%s: no secure sessions over TCP in bridge mode", peer->name);
		reply_error(peer, req, SPDM_ERR_UNSUPPORTED_REQUEST);
		return false;
	}
	return true;
}

void bridge_request(const struct peer *peer, const void *buf, size_t len)
{
	if (peer->tcp) {
		if (!check_tcp_request(peer, buf, len))
			return;
	} else if (peer->addr.smctp_addr.s_addr == b.eid) {
		log_dbg("ignoring a request from the iRoT itself (EID %u)", b.eid);
		return;
	}

	if (ready())
		forward(peer, buf, len);
	else
		wait_for_room(peer, buf, len);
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
	    from.smctp_type != r->peer.type || (from.smctp_tag & MCTP_TAG_OWNER)) {
		log_warn("unexpected message from EID %u: type %u, %zd bytes",
			 from.smctp_addr.s_addr, from.smctp_type, len);
		return false;
	}

	log_dbg("iRoT -> %s: type %u, %zd bytes, %lld ms%s", r->peer.name,
		from.smctp_type, len, (long long)(now_ms() - r->sent),
		r->expired ? ", too late" : "");
	if (!r->expired)
		peer_reply(&r->peer, from.smctp_type, rsp, len);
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
				if (!relay_response(&b.req[j]) && !b.req[j].expired)
					peer_no_reply(&b.req[j].peer);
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
			peer_no_reply(&r->peer);
		}
		if (now >= deadline(r))
			release(r);
	}

	while (b.waiting[0].buf && ready()) {
		struct waiting *w = &b.waiting[0];

		forward(&w->peer, w->buf, w->len);
		remove_waiting(0);
	}
}
