/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#define P384_DIGEST_SIZE	48
#define P384_SIG_SIZE		96
#define MLDSA87_PUB_KEY_SIZE	2592
#define MLDSA87_SIG_SIZE	4627
#define MLDSA87_MU_SIZE		64

/* Large enough for any certificate chain or leaf Caliptra returns */
#define CPTRA_CERT_MAX		25168

/* DPE profiles: which of Caliptra's two attestation keys to use */
enum dpe_profile {
	DPE_P384_SHA384 = 4,
	DPE_MLDSA87 = 5,
};

/* QUOTE_PCRS response, reported as is in the measurement manifest */
struct cptra_quote {
	uint32_t chksum;
	uint32_t fips_status;
	uint8_t pcrs[32][48];
	uint8_t nonce[32];
	uint8_t digest[48];
	uint32_t reset_ctrs[32];
	uint8_t signature_r[48];
	uint8_t signature_s[48];
};

/* All functions return 0 or a negative errno */

/* Signed quote of all PCRs. nonce is 32 bytes, or NULL for zeros. */
int cptra_quote_pcrs(const uint8_t *nonce, struct cptra_quote *quote);

/*
 * The certificates Caliptra holds for a profile, without the DPE leaf:
 * IDevID, LDevID, FMC alias and RT alias for P-384, PQ.DevID for ML-DSA-87.
 */
int cptra_get_cert_chain(enum dpe_profile profile, uint8_t buf[CPTRA_CERT_MAX], size_t *size);

/* Certificate of the default DPE context's key, which the sign calls use */
int cptra_get_leaf(enum dpe_profile profile, uint8_t buf[CPTRA_CERT_MAX], size_t *size);

int cptra_sign_p384(const uint8_t digest[P384_DIGEST_SIZE], uint8_t sig[P384_SIG_SIZE]);

/* mu: FIPS 204 external mu */
int cptra_sign_mldsa87(const uint8_t mu[MLDSA87_MU_SIZE], uint8_t sig[MLDSA87_SIG_SIZE]);

/* -ENODEV when Caliptra has no PQ.DevID key: runtime before 1.3, or no PQ seed */
int cptra_get_pq_pub_key(uint8_t pub_key[MLDSA87_PUB_KEY_SIZE]);
