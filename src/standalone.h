/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cert_chain.h"
#include "peer.h"

/*
 * Standalone mode: a libspdm responder with the capabilities and identity of
 * aspeed-irot's. Keys stay in Caliptra, which is reached over the bootmcu IPC.
 *
 * MCTP and TCP requesters have separate SPDM connections, one each, so neither
 * can end the other's sessions.
 */

/*
 * Read the certificates from Caliptra and set libspdm up, for TCP too if tcp is
 * true. Returns 0 or a negative errno.
 */
int standalone_start(bool tcp);
void standalone_stop(void);

/* Process a request and send the response */
void standalone_request(const struct peer *peer, const void *buf, size_t len);

/* The TCP client has disconnected: forget its SPDM connection */
void standalone_tcp_closed(void);

/* Seconds a TCP client in a secure session may be silent, 0 if there is none */
int standalone_tcp_session(void);

/* Milliseconds until standalone_poll() has to run, -1 if there is no deadline */
int standalone_timeout(void);

/* Terminate sessions whose heartbeat is overdue */
void standalone_poll(void);

/* For the libspdm hooks in spdm_hal.c */
const struct cert_chain *standalone_chain(enum dpe_profile profile);

/*
 * The DPE leaf key no longer matches the certificates being served, for example
 * because a new measurement was stashed. They are read again after this request.
 */
void standalone_identity_changed(void);
