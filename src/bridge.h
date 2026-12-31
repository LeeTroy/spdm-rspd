/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#include "mctp.h"

/*
 * Bridge mode: forward each SPDM message to aspeed-irot over MCTP (the
 * mctpmbox0 IPC link) and return its response. Messages are not interpreted,
 * so every SPDM version, algorithm and secure session aspeed-irot supports
 * works unchanged.
 *
 * aspeed-irot does not answer every message: it drops, for example, secured
 * messages of an unknown session. So that these do not hold up the next request,
 * a few may be in flight at a time. aspeed-irot works on them strictly in order,
 * which means an answer also settles all older requests.
 *
 * Beyond that, the newest request of each requester waits here: SPDM allows a
 * requester one outstanding request, so a newer one replaces it.
 */
#define BRIDGE_MAX_FDS	7

void bridge_init(uint8_t irot_eid, int timeout_ms);

/* Drop the requests in flight, if any, and close all sockets */
void bridge_stop(void);

/* Forward a request, now or when there is room. fd is the socket it came from, used for the response. */
void bridge_request(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len);

/* Fill in the sockets to poll for responses; returns how many */
int bridge_pollfds(struct pollfd pfd[BRIDGE_MAX_FDS]);

/* Milliseconds until bridge_poll() has to run, -1 if there is no deadline */
int bridge_timeout(void);

/* Relay responses, give up on overdue ones, and forward waiting requests */
void bridge_poll(void);
