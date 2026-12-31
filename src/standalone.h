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
#include "mctp.h"

/*
 * Standalone mode: a libspdm responder with the capabilities and identity of
 * aspeed-irot's. Keys stay in Caliptra, which is reached over the bootmcu IPC.
 */

/* Read the certificates from Caliptra and set libspdm up. 0 or a negative errno. */
int standalone_start(void);
void standalone_stop(void);

/* Process a request and send the response. fd is the socket it came from. */
void standalone_request(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len);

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
