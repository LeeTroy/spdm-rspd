/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <linux/mctp.h>

/* Message types. The MCTP and the TCP binding of SPDM use the same values. */
#define SPDM_TYPE_CLEAR		0x05
#define SPDM_TYPE_SECURED	0x06

/* The requester that sent a message, and how to answer it */
struct peer {
	bool tcp;
	uint8_t type;			/* SPDM_TYPE_* of its message */
	char name[80];			/* For the log */

	int fd;				/* MCTP: socket the message came from */
	struct sockaddr_mctp addr;
	uint32_t tcp_id;		/* TCP: connection the message came from */
};

/* Answer a request. Returns 0 or a negative errno. */
int peer_reply(const struct peer *peer, uint8_t type, const void *buf, size_t len);

/*
 * There will be no answer. An MCTP requester runs into its timeout; a TCP
 * connection is closed, as the TCP binding asks for.
 */
void peer_no_reply(const struct peer *peer);

/* Whether both are the same requester */
bool peer_same(const struct peer *a, const struct peer *b);
