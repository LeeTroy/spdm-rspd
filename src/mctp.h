/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <linux/mctp.h>

#define MCTP_TYPE_SPDM		0x05
#define MCTP_TYPE_SECURED_SPDM	0x06

/* MCTP carries no message length, so this only has to exceed any SPDM message */
#define MCTP_MSG_MAX		0x10000

int64_t now_ms(void);

/*
 * Bind to requests of one message type. A specific EID takes precedence over
 * another program's any-address bind, such as phosphor's spdmd. Returns the
 * socket or a negative errno.
 */
int mctp_listen(uint8_t eid, uint8_t type);

/* Receive a request. Returns its length, or a negative errno (-EAGAIN: none). */
ssize_t mctp_recv_request(int fd, void *buf, size_t size, struct sockaddr_mctp *peer);

/* Answer a request, with the tag it carried. Returns 0 or a negative errno. */
int mctp_reply(int fd, const struct sockaddr_mctp *peer, uint8_t type,
	       const void *buf, size_t len);
