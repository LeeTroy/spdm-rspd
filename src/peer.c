/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include "mctp.h"
#include "peer.h"
#include "tcp.h"

int peer_reply(const struct peer *peer, uint8_t type, const void *buf, size_t len)
{
	return peer->tcp ? tcp_reply(peer, type, buf, len) : mctp_reply(peer, type, buf, len);
}

void peer_no_reply(const struct peer *peer)
{
	if (peer->tcp)
		tcp_no_reply(peer);
}

bool peer_same(const struct peer *a, const struct peer *b)
{
	if (a->tcp || b->tcp)
		return a->tcp && b->tcp && a->tcp_id == b->tcp_id;
	return a->addr.smctp_addr.s_addr == b->addr.smctp_addr.s_addr &&
	       a->addr.smctp_network == b->addr.smctp_network;
}
