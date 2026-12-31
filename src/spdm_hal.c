/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

/*
 * The hooks libspdm calls for signatures, measurements and session timers.
 * Behaviour follows aspeed-irot's lib_caliptra.c, ec.c and mldsa.c, so a
 * verifier sees the same evidence from both.
 */

#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "hal/base.h"
#include "hal/library/responder/asymsignlib.h"
#include "hal/library/responder/keyexlib.h"
#include "hal/library/responder/measlib.h"
#include "library/spdm_crypt_lib.h"
#include "internal/libspdm_crypt_lib.h"

#include "cptra.h"
#include "log.h"
#include "mctp.h"
#include "standalone.h"

/* ---------------------------------------------------------------- signing */

static bool verify_p384(EVP_PKEY *key, const uint8_t *digest, const uint8_t *sig)
{
	BIGNUM *r = BN_bin2bn(sig, P384_SIG_SIZE / 2, NULL);
	BIGNUM *s = BN_bin2bn(sig + P384_SIG_SIZE / 2, P384_SIG_SIZE / 2, NULL);
	ECDSA_SIG *es = ECDSA_SIG_new();
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
	uint8_t *der = NULL;
	int len = 0;
	bool ok = false;

	if (r && s && es && ECDSA_SIG_set0(es, r, s)) {
		r = s = NULL;	/* Now owned by es */
		len = i2d_ECDSA_SIG(es, &der);
	}
	if (len > 0 && ctx && EVP_PKEY_verify_init(ctx) == 1)
		ok = EVP_PKEY_verify(ctx, der, len, digest, P384_DIGEST_SIZE) == 1;

	OPENSSL_free(der);
	EVP_PKEY_CTX_free(ctx);
	ECDSA_SIG_free(es);
	BN_free(r);
	BN_free(s);
	ERR_clear_error();
	return ok;
}

static bool sign_p384(const struct cert_chain *chain, const uint8_t *msg, size_t msg_size,
		      uint8_t *sig, size_t *sig_size)
{
	uint8_t digest[P384_DIGEST_SIZE];

	if (*sig_size < P384_SIG_SIZE ||
	    EVP_Digest(msg, msg_size, digest, NULL, EVP_sha384(), NULL) != 1 ||
	    cptra_sign_p384(digest, sig))
		return false;

	*sig_size = P384_SIG_SIZE;
	return verify_p384(chain->leaf_key, digest, sig);
}

static bool shake256(const void *a, size_t a_size, const void *b, size_t b_size,
		     const void *c, size_t c_size, uint8_t out[64])
{
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
		  EVP_DigestUpdate(ctx, a, a_size) == 1 &&
		  EVP_DigestUpdate(ctx, b, b_size) == 1 &&
		  EVP_DigestUpdate(ctx, c, c_size) == 1 &&
		  EVP_DigestFinalXOF(ctx, out, 64) == 1;

	EVP_MD_CTX_free(ctx);
	return ok;
}

static bool verify_mldsa(EVP_PKEY *key, const uint8_t *msg, size_t msg_size,
			 const void *context, size_t context_size, const uint8_t *sig)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
						  (void *)context, context_size),
		OSSL_PARAM_construct_end(),
	};
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
	EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
	bool ok = ctx && alg && EVP_PKEY_verify_message_init(ctx, alg, params) == 1 &&
		  EVP_PKEY_verify(ctx, sig, MLDSA87_SIG_SIZE, msg, msg_size) == 1;

	EVP_SIGNATURE_free(alg);
	EVP_PKEY_CTX_free(ctx);
	ERR_clear_error();
	return ok;
}

/*
 * SPDM signs with a FIPS 204 context string. DPE Sign takes no context, but it
 * accepts the external mu, which covers it:
 *   tr = SHAKE256(public key), mu = SHAKE256(tr || 0 || len(ctx) || ctx || M)
 */
static bool sign_mldsa(const struct cert_chain *chain, const uint8_t *msg, size_t msg_size,
		       const void *context, size_t context_size, uint8_t *sig, size_t *sig_size)
{
	uint8_t pub_key[MLDSA87_PUB_KEY_SIZE];
	size_t pub_size = sizeof(pub_key);
	uint8_t head[64 + 2 + 255];
	uint8_t mu[MLDSA87_MU_SIZE];

	if (*sig_size < MLDSA87_SIG_SIZE || context_size > 255 ||
	    EVP_PKEY_get_raw_public_key(chain->leaf_key, pub_key, &pub_size) != 1 ||
	    pub_size != sizeof(pub_key))
		return false;

	if (!shake256(pub_key, pub_size, NULL, 0, NULL, 0, head))
		return false;
	head[64] = 0;
	head[65] = (uint8_t)context_size;
	if (!shake256(head, 66, context, context_size, msg, msg_size, mu) ||
	    cptra_sign_mldsa87(mu, sig))
		return false;

	*sig_size = MLDSA87_SIG_SIZE;
	return verify_mldsa(chain->leaf_key, msg, msg_size, context, context_size, sig);
}

bool libspdm_responder_data_sign(
	void *spdm_context, spdm_version_number_t spdm_version, uint8_t key_pair_id,
	uint8_t op_code, uint32_t base_asym_algo, uint32_t pqc_asym_algo,
	uint32_t base_hash_algo, bool is_data_hash,
	const uint8_t *message, size_t message_size,
	uint8_t *signature, size_t *sig_size)
{
	/* What SPDM 1.2 and later sign: a 100-byte prefix and the transcript hash */
	uint8_t tbs[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + P384_DIGEST_SIZE];
	uint8_t *hash = tbs + SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE;
	const struct cert_chain *chain;
	const void *context;
	size_t context_size;
	int64_t start = now_ms();
	bool ok;

	if ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) < SPDM_MESSAGE_VERSION_12 ||
	    base_hash_algo != SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384)
		return false;

	libspdm_create_signing_context(spdm_version, op_code, false, tbs);
	if (is_data_hash) {
		if (message_size != P384_DIGEST_SIZE)
			return false;
		memcpy(hash, message, P384_DIGEST_SIZE);
	} else if (!libspdm_hash_all(base_hash_algo, message, message_size, hash)) {
		return false;
	}

	chain = standalone_chain(pqc_asym_algo ? DPE_MLDSA87 : DPE_P384_SHA384);
	if (!chain->leaf_key)
		return false;

	if (pqc_asym_algo) {
		context = libspdm_get_signing_context_string(spdm_version, op_code, false,
							     &context_size);
		ok = sign_mldsa(chain, tbs, sizeof(tbs), context, context_size,
				signature, sig_size);
	} else {
		ok = sign_p384(chain, tbs, sizeof(tbs), signature, sig_size);
	}

	if (!ok) {
		log_err("Caliptra did not produce a signature that matches the certificate");
		standalone_identity_changed();
		return false;
	}

	log_info("%s signature in %lld ms", pqc_asym_algo ? "ML-DSA-87" : "ECDSA P-384",
		 (long long)(now_ms() - start));
	return true;
}

/* ----------------------------------------------------------- measurements */

/*
 * One measurement: index 0xFD, the measurement manifest, holding Caliptra's
 * complete PCR quote. A manifest is always raw, whatever the request asks for.
 */
#define MANIFEST_INDEX	SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST

struct manifest_block {
	spdm_measurement_block_dmtf_t hdr;
	struct cptra_quote quote;
} __attribute__((packed));

/* Requester nonces end up in signed quotes; without one the quote's nonce is zero */
static bool read_manifest(const uint8_t *nonce, struct manifest_block *block)
{
	struct cptra_quote quote;

	if (cptra_quote_pcrs(nonce, &quote))
		return false;

	block->hdr.measurement_block_common_header.index = MANIFEST_INDEX;
	block->hdr.measurement_block_common_header.measurement_specification =
		SPDM_MEASUREMENT_SPECIFICATION_DMTF;
	block->hdr.measurement_block_common_header.measurement_size =
		sizeof(spdm_measurement_block_dmtf_header_t) + sizeof(quote);
	block->hdr.measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
		SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MEASUREMENT_MANIFEST |
		SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
	block->hdr.measurement_block_dmtf_header.dmtf_spec_measurement_value_size = sizeof(quote);
	memcpy(&block->quote, &quote, sizeof(quote));
	return true;
}

libspdm_return_t libspdm_measurement_collection(
	void *spdm_context, const uint32_t *session_id, spdm_version_number_t spdm_version,
	uint8_t measurement_specification, uint32_t measurement_hash_algo,
	uint8_t measurement_index, uint8_t request_attribute, const uint8_t *requester_nonce,
	uint8_t slot_id_param, size_t request_context_size, const void *request_context,
	uint8_t *content_changed, uint8_t *measurements_count,
	void *measurements, size_t *measurements_size)
{
	/* Changes between requests are not tracked */
	if (content_changed)
		*content_changed = SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION;

	switch (measurement_index) {
	case SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS:
		*measurements_count = 1;
		return LIBSPDM_STATUS_SUCCESS;
	case SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS:
	case MANIFEST_INDEX:
		break;
	default:
		return LIBSPDM_STATUS_MEAS_INVALID_INDEX;
	}

	if (*measurements_size < sizeof(struct manifest_block))
		return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
	if (!read_manifest(requester_nonce, measurements))
		return LIBSPDM_STATUS_BUSY_PEER;

	*measurements_count = 1;
	*measurements_size = sizeof(struct manifest_block);
	return LIBSPDM_STATUS_SUCCESS;
}

bool libspdm_measurement_opaque_data(
	void *spdm_context, const uint32_t *session_id, spdm_version_number_t spdm_version,
	uint8_t measurement_specification, uint32_t measurement_hash_algo,
	uint8_t measurement_index, uint8_t request_attribute,
	size_t request_context_size, const void *request_context,
	void *opaque_data, size_t *opaque_data_size)
{
	*opaque_data_size = 0;
	return true;
}

/*
 * Hash of the block an unsigned GET_MEASUREMENTS returns. A verifier can
 * reproduce it because Caliptra's quote signatures are deterministic. The one
 * measurement is all TCB, so both summary types hash the same block.
 */
bool libspdm_generate_measurement_summary_hash(
	void *spdm_context, spdm_version_number_t spdm_version, uint32_t base_hash_algo,
	uint8_t measurement_specification, uint32_t measurement_hash_algo,
	uint8_t measurement_summary_hash_type, uint8_t *measurement_summary_hash,
	uint32_t measurement_summary_hash_size)
{
	struct manifest_block block;

	if (measurement_summary_hash_type != SPDM_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH &&
	    measurement_summary_hash_type != SPDM_REQUEST_ALL_MEASUREMENTS_HASH)
		return false;
	if (measurement_summary_hash_size != libspdm_get_hash_size(base_hash_algo))
		return false;

	return read_manifest(NULL, &block) &&
	       libspdm_hash_all(base_hash_algo, &block, sizeof(block), measurement_summary_hash);
}

/* ------------------------------------------------------------ opaque data */

bool libspdm_challenge_opaque_data(
	void *spdm_context, spdm_version_number_t spdm_version, uint8_t slot_id,
	size_t request_context_size, const void *request_context,
	void *opaque_data, size_t *opaque_data_size)
{
	*opaque_data_size = 0;
	return true;
}

bool libspdm_key_exchange_rsp_opaque_data(
	void *spdm_context, spdm_version_number_t spdm_version, uint8_t measurement_hash_type,
	uint8_t slot_id, uint8_t session_policy,
	const void *req_opaque_data, size_t req_opaque_data_size,
	void *opaque_data, size_t *opaque_data_size)
{
	/* libspdm then fills in the default secured message version selection */
	return false;
}

bool libspdm_finish_rsp_opaque_data(
	void *spdm_context, uint32_t session_id, spdm_version_number_t spdm_version,
	uint8_t req_slot_id, const void *req_opaque_data, size_t req_opaque_data_size,
	void *opaque_data, size_t *opaque_data_size)
{
	*opaque_data_size = 0;
	return true;
}
