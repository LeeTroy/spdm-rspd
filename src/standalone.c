/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "hal/base.h"
#include "hal/library/responder/watchdoglib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_responder_lib.h"
#include "library/spdm_transport_mctp_lib.h"

#include "cptra.h"
#include "log.h"
#include "standalone.h"

/* Largest single message; anything larger is chunked */
#define DATA_TRANSFER_SIZE	0x1200
/* Must hold the ML-DSA certificate chain, about 24 KB */
#define MAX_SPDM_MSG_SIZE	0x10000
#define BUFFER_SIZE \
	(LIBSPDM_MCTP_TRANSPORT_HEADER_SIZE + DATA_TRANSFER_SIZE + LIBSPDM_MCTP_TRANSPORT_TAIL_SIZE)

/*
 * Time the requester must allow for a signature, 2^n microseconds. An ML-DSA-87
 * signature was seen to take up to 2.5 s, and it may first have to wait for one
 * that aspeed-irot asked Caliptra for, so allow 8.4 s. The same wait applies to
 * ECDSA, which itself takes 0.1 s: allow 4.2 s.
 */
#define CT_EXPONENT_ECDSA	22
#define CT_EXPONENT_MLDSA	23

#define HEARTBEAT_PERIOD	0xf0	/* Seconds, as in aspeed-irot */

static struct {
	void *ctx, *scratch;
	struct cert_chain ecdsa, mldsa;
	bool identity_changed;

	/* The request being processed */
	const uint8_t *req;
	size_t req_size;
	struct sockaddr_mctp peer;
	int fd;

	struct {
		bool used;
		uint32_t session_id;
		int64_t period_ms, deadline;
	} timer[LIBSPDM_MAX_SESSION_COUNT];
} s;

static uint8_t io_buf[BUFFER_SIZE];

const struct cert_chain *standalone_chain(enum dpe_profile profile)
{
	return profile == DPE_MLDSA87 ? &s.mldsa : &s.ecdsa;
}

void standalone_identity_changed(void)
{
	s.identity_changed = true;
}

/* -------------------------------------------------------------- device I/O */

static libspdm_return_t dev_send(void *ctx, size_t size, const void *msg, uint64_t timeout)
{
	const uint8_t *p = msg;

	/* libspdm's MCTP binding puts the message type in the first byte */
	if (size < 2 || mctp_reply(s.fd, &s.peer, p[0], p + 1, size - 1))
		return LIBSPDM_STATUS_SEND_FAIL;
	return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dev_receive(void *ctx, size_t *size, void **msg, uint64_t timeout)
{
	uint8_t *p = *msg;

	if (!s.req || s.req_size + 1 > *size)
		return LIBSPDM_STATUS_RECEIVE_FAIL;
	p[0] = s.peer.smctp_type;
	memcpy(p + 1, s.req, s.req_size);
	*size = s.req_size + 1;
	s.req = NULL;
	return LIBSPDM_STATUS_SUCCESS;
}

/* libspdm never holds the send and the receive buffer at the same time */
static libspdm_return_t acquire_buffer(void *ctx, void **buf)
{
	*buf = io_buf;
	return LIBSPDM_STATUS_SUCCESS;
}

static void release_buffer(void *ctx, const void *buf)
{
}

/* ---------------------------------------------------------- session timers */

bool libspdm_start_watchdog(void *spdm_context, uint32_t session_id, uint16_t timeout)
{
	libspdm_stop_watchdog(spdm_context, session_id);
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (s.timer[i].used)
			continue;
		s.timer[i].used = true;
		s.timer[i].session_id = session_id;
		s.timer[i].period_ms = (int64_t)timeout * 1000;
		s.timer[i].deadline = now_ms() + s.timer[i].period_ms;
		return true;
	}
	return false;
}

bool libspdm_stop_watchdog(void *spdm_context, uint32_t session_id)
{
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (s.timer[i].used && s.timer[i].session_id == session_id)
			s.timer[i].used = false;
	}
	return true;
}

bool libspdm_reset_watchdog(void *spdm_context, uint32_t session_id)
{
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (s.timer[i].used && s.timer[i].session_id == session_id) {
			s.timer[i].deadline = now_ms() + s.timer[i].period_ms;
			return true;
		}
	}
	return false;
}

int standalone_timeout(void)
{
	int64_t next = -1, left;

	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (s.timer[i].used && (next < 0 || s.timer[i].deadline < next))
			next = s.timer[i].deadline;
	}
	if (next < 0)
		return -1;
	left = next - now_ms();
	return left > 0 ? (int)left : 0;
}

void standalone_poll(void)
{
	int64_t now = now_ms();

	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (!s.timer[i].used || now < s.timer[i].deadline)
			continue;
		s.timer[i].used = false;
		log_info("session 0x%08x: heartbeat overdue, terminated", s.timer[i].session_id);
		libspdm_terminate_session(s.ctx, s.timer[i].session_id);
	}
}

/* ------------------------------------------------------------------- setup */

static bool set_local(void *ctx, libspdm_data_type_t type, uint8_t slot,
		      const void *data, size_t size)
{
	libspdm_data_parameter_t param = { .location = LIBSPDM_DATA_LOCATION_LOCAL };
	libspdm_return_t status;

	param.additional_data[0] = slot;
	status = libspdm_set_data(ctx, type, &param, data, size);
	if (LIBSPDM_STATUS_IS_ERROR(status))
		log_err("libspdm_set_data(%d) failed: 0x%08x", type, status);
	return LIBSPDM_STATUS_IS_SUCCESS(status);
}

#define SET(ctx, type, ctype, value) \
	set_local(ctx, type, 0, &(ctype){ value }, sizeof(ctype))

/* Slot 0 holds the chain that matches the algorithm just negotiated */
static void connection_state_changed(void *ctx, libspdm_connection_state_t state)
{
	libspdm_data_parameter_t param = { .location = LIBSPDM_DATA_LOCATION_CONNECTION };
	const struct cert_chain *chain;
	uint32_t pqc = 0;
	size_t size = sizeof(pqc);

	if (state == LIBSPDM_CONNECTION_STATE_NOT_STARTED ||
	    state == LIBSPDM_CONNECTION_STATE_AFTER_VERSION) {
		/* GET_VERSION ends all sessions without calling the stop hook */
		memset(s.timer, 0, sizeof(s.timer));
		return;
	}
	if (state == LIBSPDM_CONNECTION_STATE_AUTHENTICATED)
		log_info("EID %u: authenticated", s.peer.smctp_addr.s_addr);
	if (state != LIBSPDM_CONNECTION_STATE_NEGOTIATED)
		return;

	libspdm_get_data(ctx, LIBSPDM_DATA_PQC_ASYM_ALGO, &param, &pqc, &size);
	chain = standalone_chain(pqc ? DPE_MLDSA87 : DPE_P384_SHA384);
	set_local(ctx, LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN, 0, chain->data, chain->size);
	log_info("EID %u: negotiated %s", s.peer.smctp_addr.s_addr,
		 pqc ? "ML-DSA-87" : "ECDSA P-384");
}

static bool configure(void *ctx)
{
	const spdm_version_number_t versions[] = {
		/* The 0xFD manifest index is defined from SPDM 1.2 onwards */
		SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
		SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT,
		SPDM_MESSAGE_VERSION_14 << SPDM_VERSION_NUMBER_SHIFT_BIT,
	};
	const uint32_t caps =
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP |
		SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
	bool pqc = s.mldsa.data != NULL;

	return set_local(ctx, LIBSPDM_DATA_SPDM_VERSION, 0, versions, sizeof(versions)) &&
	       SET(ctx, LIBSPDM_DATA_CAPABILITY_FLAGS, uint32_t, caps) &&
	       SET(ctx, LIBSPDM_DATA_CAPABILITY_CT_EXPONENT, uint8_t,
		   pqc ? CT_EXPONENT_MLDSA : CT_EXPONENT_ECDSA) &&
	       SET(ctx, LIBSPDM_DATA_MEASUREMENT_SPEC, uint8_t,
		   SPDM_MEASUREMENT_SPECIFICATION_DMTF) &&
	       SET(ctx, LIBSPDM_DATA_MEASUREMENT_HASH_ALGO, uint32_t,
		   SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384) &&
	       SET(ctx, LIBSPDM_DATA_BASE_ASYM_ALGO, uint32_t,
		   SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384) &&
	       SET(ctx, LIBSPDM_DATA_BASE_HASH_ALGO, uint32_t,
		   SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384) &&
	       SET(ctx, LIBSPDM_DATA_REQ_BASE_ASYM_ALG, uint16_t,
		   SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384) &&
	       SET(ctx, LIBSPDM_DATA_DHE_NAME_GROUP, uint16_t,
		   SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1) &&
	       SET(ctx, LIBSPDM_DATA_AEAD_CIPHER_SUITE, uint16_t,
		   SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM) &&
	       SET(ctx, LIBSPDM_DATA_KEY_SCHEDULE, uint16_t,
		   SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM) &&
	       SET(ctx, LIBSPDM_DATA_OTHER_PARAMS_SUPPORT, uint8_t,
		   SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1) &&
	       SET(ctx, LIBSPDM_DATA_HEARTBEAT_PERIOD, uint8_t, HEARTBEAT_PERIOD) &&
	       SET(ctx, LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK, uint8_t, 0x01) &&
	       /* Prefer ML-DSA when the requester offers both, as aspeed-irot does */
	       (!pqc || (SET(ctx, LIBSPDM_DATA_PQC_ASYM_ALGO, uint32_t,
			     SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87) &&
			 SET(ctx, LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST, bool, true))) &&
	       set_local(ctx, LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN, 0,
			 s.ecdsa.data, s.ecdsa.size);
}

int standalone_start(void)
{
	uint8_t pq_key[MLDSA87_PUB_KEY_SIZE];
	size_t scratch_size;
	void *ctx;
	int ret;

	ret = cert_chain_build(DPE_P384_SHA384, &s.ecdsa);
	if (ret)
		goto fail;
	if (cptra_get_pq_pub_key(pq_key) || cert_chain_build(DPE_MLDSA87, &s.mldsa))
		log_warn("ML-DSA-87 is not available, offering ECDSA only");

	ret = -ENOMEM;
	ctx = calloc(1, libspdm_get_context_size());
	if (!ctx)
		goto fail;
	s.ctx = ctx;

	ret = -EIO;
	if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(ctx)))
		goto fail;
	libspdm_register_device_io_func(ctx, dev_send, dev_receive);
	libspdm_register_transport_layer_func(ctx, MAX_SPDM_MSG_SIZE,
					      LIBSPDM_MCTP_TRANSPORT_HEADER_SIZE,
					      LIBSPDM_MCTP_TRANSPORT_TAIL_SIZE,
					      libspdm_transport_mctp_encode_message,
					      libspdm_transport_mctp_decode_message);
	libspdm_register_device_buffer_func(ctx, sizeof(io_buf), sizeof(io_buf),
					    acquire_buffer, release_buffer,
					    acquire_buffer, release_buffer);
	libspdm_register_connection_state_callback_func(ctx, connection_state_changed);

	scratch_size = libspdm_get_sizeof_required_scratch_buffer(ctx);
	s.scratch = calloc(1, scratch_size);
	if (!s.scratch) {
		ret = -ENOMEM;
		goto fail;
	}
	libspdm_set_scratch_buffer(ctx, s.scratch, scratch_size);

	if (!configure(ctx) || !libspdm_check_context(ctx)) {
		log_err("libspdm rejected the configuration");
		goto fail;
	}

	s.identity_changed = false;
	return 0;
fail:
	standalone_stop();
	return ret;
}

void standalone_stop(void)
{
	if (s.ctx)
		libspdm_deinit_context(s.ctx);
	free(s.ctx);
	free(s.scratch);
	cert_chain_free(&s.ecdsa);
	cert_chain_free(&s.mldsa);
	memset(&s, 0, sizeof(s));
}

void standalone_request(int fd, const struct sockaddr_mctp *peer, const void *buf, size_t len)
{
	static unsigned int failures;
	libspdm_return_t status;

	/* A failed rebuild below left no context: try again */
	if (!s.ctx && standalone_start())
		return;

	s.fd = fd;
	s.peer = *peer;
	s.req = buf;
	s.req_size = len;
	status = libspdm_responder_dispatch_message(s.ctx);
	s.req = NULL;

	if (LIBSPDM_STATUS_IS_ERROR(status) && log_sparse(&failures))
		log_warn("EID %u: request dropped, libspdm status 0x%08x (%u so far)",
			 peer->smctp_addr.s_addr, status, failures);

	if (s.identity_changed) {
		log_warn("reading the certificates again; requesters have to reconnect");
		standalone_stop();
		standalone_start();
	}
}
