/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "peer.h"

/*
 * SPDM over TCP (DMTF DSP0287 1.0), "reach down" model: the requester connects.
 *
 * One client is served at a time; an SPDM connection ends with its TCP
 * connection. The binding forbids TLS, so anyone who can reach the port can ask
 * for signatures. These occupy Caliptra, which aspeed-irot needs too: a client
 * that keeps it busy is slowed down.
 */
#define TCP_DEFAULT_PORT	4194

/* Largest payload accepted: DataTransferSize plus the framing of a secured message */
#define TCP_MSG_MAX		(0x1200 + 32)

#define TCP_MAX_FDS		2

struct tcp_ops {
	/* Handle a request. It must lead to peer_reply() or peer_no_reply(). */
	void (*request)(const struct peer *peer, const void *buf, size_t len);
	/* The client has gone, and with it the SPDM connection */
	void (*closed)(void);
	/* Milliseconds the client may stay silent */
	int (*idle_ms)(void);
};

/*
 * Listen on "ADDR", "ADDR:PORT", "IPv6-ADDR" or "[IPv6-ADDR]:PORT". Returns 0 or a
 * negative errno; -EINVAL if the address is not valid.
 */
int tcp_open(const char *where, const struct tcp_ops *ops);
void tcp_close(void);

/* Close the client's connection, if there is one; not from within a request */
void tcp_disconnect(void);
/* The same, but leave it to the next tcp_poll() */
void tcp_drop(void);

int tcp_reply(const struct peer *peer, uint8_t type, const void *buf, size_t len);
void tcp_no_reply(const struct peer *peer);

/* Fill in the sockets to poll, with fd -1 for unused ones */
void tcp_pollfds(struct pollfd pfd[TCP_MAX_FDS]);

/* Milliseconds until tcp_poll() has to run, -1 if there is no deadline */
int tcp_timeout(void);

/* Accept a client, serve at most one request, and enforce the time limits */
void tcp_poll(const struct pollfd pfd[TCP_MAX_FDS]);

/* Describe the listener and the client */
void tcp_status(char *buf, size_t size);
