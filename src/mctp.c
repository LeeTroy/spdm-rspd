/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "mctp.h"

int64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int mctp_listen(uint8_t eid, uint8_t type)
{
	struct sockaddr_mctp addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = MCTP_NET_ANY,
		.smctp_addr.s_addr = eid,
		.smctp_type = type,
	};
	int fd, ret;

	fd = socket(AF_MCTP, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr))) {
		ret = -errno;
		close(fd);
		return ret;
	}

	return fd;
}

ssize_t mctp_recv_request(int fd, void *buf, size_t size, struct peer *peer)
{
	struct sockaddr_mctp *addr = &peer->addr;
	socklen_t alen = sizeof(*addr);
	ssize_t len;

	len = recvfrom(fd, buf, size, MSG_TRUNC, (struct sockaddr *)addr, &alen);
	if (len < 0)
		return -errno;
	if ((size_t)len > size)
		return -EMSGSIZE;
	/* Only the owner of a tag sends requests */
	if (len == 0 || !(addr->smctp_tag & MCTP_TAG_OWNER))
		return -EBADMSG;

	peer->tcp = false;
	peer->type = addr->smctp_type;
	peer->fd = fd;
	snprintf(peer->name, sizeof(peer->name), "EID %u", addr->smctp_addr.s_addr);

	return len;
}

int mctp_reply(const struct peer *peer, uint8_t type, const void *buf, size_t len)
{
	static unsigned int failures;
	struct sockaddr_mctp addr = peer->addr;
	ssize_t ret;

	addr.smctp_type = type;
	addr.smctp_tag &= ~MCTP_TAG_OWNER;

	ret = sendto(peer->fd, buf, len, 0, (struct sockaddr *)&addr, sizeof(addr));
	if (ret < 0) {
		ret = -errno;
		/* Usually the requester gave up, and the kernel forgot its tag */
		if (log_sparse(&failures))
			log_warn("reply to %s failed: %s (%u so far)",
				 peer->name, strerror(-ret), failures);
		return ret;
	}

	return 0;
}
