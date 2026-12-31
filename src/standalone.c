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
#include "library/spdm_transport_tcp_lib.h"
#include "industry_standard/spdm_tcp_binding.h"

#include "cptra.h"
#include "log.h"
#include "mctp.h"
#include "standalone.h"
#include "tcp.h"

/* Largest single message; anything larger is chunked */
#define DATA_TRANSFER_SIZE	0x1200
/* Must hold the ML-DSA certificate chain, about 24 KB */
#define MAX_SPDM_MSG_SIZE	0x10000
#define BUFFER_SIZE(tp) \
	(LIBSPDM_##tp##_TRANSPORT_HEADER_SIZE + DATA_TRANSFER_SIZE + LIBSPDM_##tp##_TRANSPORT_TAIL_SIZE)
#define MAX(a, b)	((a) > (b) ? (a) : (b))

_Static_assert(TCP_MSG_MAX >= DATA_TRANSFER_SIZE + 24,
	       "a full secured message must fit: session ID, two lengths and MAC");

/*
 * Time the requester must allow for a signature, 2^n microseconds. An ML-DSA-87
 * signature was seen to take up to 2.5 s, and it may first have to wait for one
 * that aspeed-irot asked Caliptra for, so allow 8.4 s. The same wait applies to
 * ECDSA, which itself takes 0.1 s: allow 4.2 s.
 */
#define CT_EXPONENT_ECDSA	22
#define CT_EXPONENT_MLDSA	23

#define HEARTBEAT_PERIOD	0xf0	/* Seconds, as in aspeed-irot */

/* One SPDM connection */
struct responder {
	void *ctx, *scratch;
	struct peer peer;		/* The request being processed, or the last one */
	bool replied;
	uint32_t session[LIBSPDM_MAX_SESSION_COUNT];	/* Established, 0: unused */

	struct {
		bool used;
		uint32_t session_id;
		int64_t period_ms, deadline;
	} timer[LIBSPDM_MAX_SESSION_COUNT];
};

enum { MCTP, TCP, RESPONDERS };

static struct {
	bool tcp;
	struct cert_chain ecdsa, mldsa;
	bool identity_changed;
	struct responder r[RESPONDERS];

	/* The request being processed */
	const uint8_t *req;
	size_t req_size;
} s;

/* Requests are processed one at a time, so the responders share it */
static uint8_t io_buf[MAX(BUFFER_SIZE(MCTP), BUFFER_SIZE(TCP))];

static struct responder *responder_of(void *ctx)
{
	return &s.r[ctx == s.r[TCP].ctx ? TCP : MCTP];
}

const struct cert_chain *standalone_chain(enum dpe_profile profile)
{
	return profile == DPE_MLDSA87 ? &s.mldsa : &s.ecdsa;
}

void standalone_identity_changed(void)
{
	s.identity_changed = true;
}

/* -------------------------------------------------------------- device I/O */

static int transport_header(const struct responder *r)
{
	/* MCTP: libspdm puts the message type in the first byte */
	return r == &s.r[TCP] ? sizeof(spdm_tcp_binding_header_t) : 1;
}

static libspdm_return_t dev_send(void *ctx, size_t size, const void *msg, uint64_t timeout)
{
	struct responder *r = responder_of(ctx);
	size_t hdr = transport_header(r);
	const uint8_t *p = msg;
	uint8_t type;

	if (size <= hdr)
		return LIBSPDM_STATUS_SEND_FAIL;
	type = r == &s.r[TCP] ? ((const spdm_tcp_binding_header_t *)msg)->message_type : p[0];
	r->replied = true;
	if (peer_reply(&r->peer, type, p + hdr, size - hdr))
		return LIBSPDM_STATUS_SEND_FAIL;
	return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t dev_receive(void *ctx, size_t *size, void **msg, uint64_t timeout)
{
	struct responder *r = responder_of(ctx);
	size_t hdr = transport_header(r);
	uint8_t *p = *msg;

	if (!s.req || s.req_size + hdr > *size)
		return LIBSPDM_STATUS_RECEIVE_FAIL;
	if (r == &s.r[TCP]) {
		*(spdm_tcp_binding_header_t *)p = (spdm_tcp_binding_header_t){
			.payload_length = s.req_size,
			.binding_version = 1,
			.message_type = r->peer.type,
		};
	} else {
		p[0] = r->peer.type;
	}
	memcpy(p + hdr, s.req, s.req_size);
	*size = s.req_size + hdr;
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
	struct responder *r = responder_of(spdm_context);

	libspdm_stop_watchdog(spdm_context, session_id);
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (r->timer[i].used)
			continue;
		r->timer[i].used = true;
		r->timer[i].session_id = session_id;
		r->timer[i].period_ms = (int64_t)timeout * 1000;
		r->timer[i].deadline = now_ms() + r->timer[i].period_ms;
		return true;
	}
	return false;
}

bool libspdm_stop_watchdog(void *spdm_context, uint32_t session_id)
{
	struct responder *r = responder_of(spdm_context);

	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (r->timer[i].used && r->timer[i].session_id == session_id)
			r->timer[i].used = false;
	}
	return true;
}

bool libspdm_reset_watchdog(void *spdm_context, uint32_t session_id)
{
	struct responder *r = responder_of(spdm_context);

	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (r->timer[i].used && r->timer[i].session_id == session_id) {
			r->timer[i].deadline = now_ms() + r->timer[i].period_ms;
			return true;
		}
	}
	return false;
}

int standalone_timeout(void)
{
	int64_t next = -1, left;

	for (struct responder *r = s.r; r < &s.r[RESPONDERS]; r++) {
		for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
			if (r->timer[i].used && (next < 0 || r->timer[i].deadline < next))
				next = r->timer[i].deadline;
		}
	}
	if (next < 0)
		return -1;
	left = next - now_ms();
	return left > 0 ? (int)left : 0;
}

void standalone_poll(void)
{
	int64_t now = now_ms();

	for (struct responder *r = s.r; r < &s.r[RESPONDERS]; r++) {
		for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
			if (!r->timer[i].used || now < r->timer[i].deadline)
				continue;
			r->timer[i].used = false;
			log_info("%s: session 0x%08x: heartbeat overdue, terminated",
				 r->peer.name, r->timer[i].session_id);
			libspdm_terminate_session(r->ctx, r->timer[i].session_id);
		}
	}
}

/* Track which sessions are established, for the idle limit of TCP clients */
static void session_state_changed(void *ctx, uint32_t session_id, libspdm_session_state_t state)
{
	struct responder *r = responder_of(ctx);

	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (r->session[i] == session_id)
			r->session[i] = 0;
	}
	if (state != LIBSPDM_SESSION_STATE_ESTABLISHED)
		return;
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		if (!r->session[i]) {
			r->session[i] = session_id;
			return;
		}
	}
}

/* For the ways in which libspdm ends all sessions without calling the hooks */
static void forget_sessions(struct responder *r)
{
	memset(r->timer, 0, sizeof(r->timer));
	memset(r->session, 0, sizeof(r->session));
}

int standalone_tcp_session(void)
{
	for (size_t i = 0; i < LIBSPDM_MAX_SESSION_COUNT; i++) {
		/* The heartbeat timer allows twice the period; let it act first */
		if (s.r[TCP].session[i])
			return 2 * HEARTBEAT_PERIOD + 10;
	}
	return 0;
}

void standalone_tcp_closed(void)
{
	if (!s.r[TCP].ctx)
		return;
	libspdm_reset_context(s.r[TCP].ctx);
	forget_sessions(&s.r[TCP]);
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
	struct responder *r = responder_of(ctx);
	const struct cert_chain *chain;
	uint32_t pqc = 0;
	size_t size = sizeof(pqc);

	if (state == LIBSPDM_CONNECTION_STATE_NOT_STARTED ||
	    state == LIBSPDM_CONNECTION_STATE_AFTER_VERSION) {
		/* GET_VERSION ends all sessions without calling the stop hook */
		forget_sessions(r);
		return;
	}
	if (state == LIBSPDM_CONNECTION_STATE_AUTHENTICATED)
		log_info("%s: authenticated", r->peer.name);
	if (state != LIBSPDM_CONNECTION_STATE_NEGOTIATED)
		return;

	libspdm_get_data(ctx, LIBSPDM_DATA_PQC_ASYM_ALGO, &param, &pqc, &size);
	chain = standalone_chain(pqc ? DPE_MLDSA87 : DPE_P384_SHA384);
	set_local(ctx, LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN, 0, chain->data, chain->size);
	log_info("%s: negotiated %s", r->peer.name, pqc ? "ML-DSA-87" : "ECDSA P-384");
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

static int responder_start(struct responder *r)
{
	bool tcp = r == &s.r[TCP];
	size_t scratch_size;
	size_t buf_size = tcp ? BUFFER_SIZE(TCP) : BUFFER_SIZE(MCTP);
	void *ctx;

	ctx = calloc(1, libspdm_get_context_size());
	if (!ctx)
		return -ENOMEM;
	r->ctx = ctx;

	if (LIBSPDM_STATUS_IS_ERROR(libspdm_init_context(ctx)))
		return -EIO;
	libspdm_register_device_io_func(ctx, dev_send, dev_receive);
	if (tcp)
		libspdm_register_transport_layer_func(ctx, MAX_SPDM_MSG_SIZE,
						      LIBSPDM_TCP_TRANSPORT_HEADER_SIZE,
						      LIBSPDM_TCP_TRANSPORT_TAIL_SIZE,
						      libspdm_transport_tcp_encode_message,
						      libspdm_transport_tcp_decode_message);
	else
		libspdm_register_transport_layer_func(ctx, MAX_SPDM_MSG_SIZE,
						      LIBSPDM_MCTP_TRANSPORT_HEADER_SIZE,
						      LIBSPDM_MCTP_TRANSPORT_TAIL_SIZE,
						      libspdm_transport_mctp_encode_message,
						      libspdm_transport_mctp_decode_message);
	libspdm_register_device_buffer_func(ctx, buf_size, buf_size,
					    acquire_buffer, release_buffer,
					    acquire_buffer, release_buffer);
	libspdm_register_connection_state_callback_func(ctx, connection_state_changed);
	libspdm_register_session_state_callback_func(ctx, session_state_changed);

	scratch_size = libspdm_get_sizeof_required_scratch_buffer(ctx);
	r->scratch = calloc(1, scratch_size);
	if (!r->scratch)
		return -ENOMEM;
	libspdm_set_scratch_buffer(ctx, r->scratch, scratch_size);

	if (!configure(ctx) || !libspdm_check_context(ctx)) {
		log_err("libspdm rejected the configuration");
		return -EIO;
	}
	return 0;
}

int standalone_start(bool tcp)
{
	uint8_t pq_key[MLDSA87_PUB_KEY_SIZE];
	int ret;

	s.tcp = tcp;
	ret = cert_chain_build(DPE_P384_SHA384, &s.ecdsa);
	if (ret)
		goto fail;
	if (cptra_get_pq_pub_key(pq_key) || cert_chain_build(DPE_MLDSA87, &s.mldsa))
		log_warn("ML-DSA-87 is not available, offering ECDSA only");

	ret = responder_start(&s.r[MCTP]);
	if (!ret && tcp)
		ret = responder_start(&s.r[TCP]);
	if (ret)
		goto fail;

	s.identity_changed = false;
	return 0;
fail:
	standalone_stop();
	return ret;
}

void standalone_stop(void)
{
	bool tcp = s.tcp;

	for (struct responder *r = s.r; r < &s.r[RESPONDERS]; r++) {
		if (r->ctx)
			libspdm_deinit_context(r->ctx);
		free(r->ctx);
		free(r->scratch);
	}
	cert_chain_free(&s.ecdsa);
	cert_chain_free(&s.mldsa);
	memset(&s, 0, sizeof(s));
	s.tcp = tcp;		/* For a restart in standalone_request() */
}

void standalone_request(const struct peer *peer, const void *buf, size_t len)
{
	struct responder *r = &s.r[peer->tcp ? TCP : MCTP];
	static unsigned int failures;
	libspdm_return_t status;

	/* A failed rebuild below left no context: try again */
	if (!r->ctx && standalone_start(s.tcp)) {
		peer_no_reply(peer);
		return;
	}

	r->peer = *peer;
	r->replied = false;
	s.req = buf;
	s.req_size = len;
	status = libspdm_responder_dispatch_message(r->ctx);
	s.req = NULL;

	if (!r->replied)
		peer_no_reply(peer);
	if (LIBSPDM_STATUS_IS_ERROR(status) && log_sparse(&failures))
		log_warn("%s: request dropped, libspdm status 0x%08x (%u so far)",
			 peer->name, status, failures);

	if (s.identity_changed) {
		log_warn("reading the certificates again; requesters have to reconnect");
		standalone_stop();
		standalone_start(s.tcp);
		tcp_drop();
	}
}
