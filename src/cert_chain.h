/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <openssl/evp.h>

#include "cptra.h"

/* An SPDM certificate chain (Length, RootHash, certificates) and its leaf key */
struct cert_chain {
	uint8_t *data;
	size_t size;
	EVP_PKEY *leaf_key;
};

/*
 * Build the chain aspeed-irot serves for the same algorithm:
 *   P-384:     ASPEED root CA, sub CA, IDevID, LDevID, FMC alias, RT alias, DPE leaf
 *   ML-DSA-87: ML-DSA root CA, PQ.DevID, DPE leaf
 * Every signature in it is checked. Returns 0 or a negative errno.
 */
int cert_chain_build(enum dpe_profile profile, struct cert_chain *chain);
void cert_chain_free(struct cert_chain *chain);
