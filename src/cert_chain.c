/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/x509.h>

#include "cert_chain.h"
#include "certs/cptra_ca_certs.h"
#include "certs/cptra_pq_root_ca.h"
#include "log.h"

#define HASH_SIZE	48	/* SHA-384, the only base hash offered */
#define MAX_CERTS	8

struct builder {
	uint8_t *buf;
	size_t size, max;
};

static int append(struct builder *b, const void *data, size_t size)
{
	if (size > b->max - b->size)
		return -EMSGSIZE;
	memcpy(b->buf + b->size, data, size);
	b->size += size;
	return 0;
}

/* The name alone is not enough: a re-keyed CA can keep its subject */
static bool issued_by(X509 *cert, X509 *issuer)
{
	bool ok = X509_NAME_cmp(X509_get_issuer_name(cert), X509_get_subject_name(issuer)) == 0 &&
		  X509_verify(cert, X509_get0_pubkey(issuer)) == 1;

	ERR_clear_error();
	return ok;
}

/* Find the ASPEED sub CA that issued the IDevID, the first certificate in chain */
static const struct cptra_ca_cert *find_sub_ca(const uint8_t *chain, size_t size)
{
	const struct cptra_ca_cert *found = NULL;
	const uint8_t *p = chain;
	X509 *idevid = d2i_X509(NULL, &p, size);

	for (uint32_t i = 0; idevid && !found && i < cptra_aspeed_sub_ca_count; i++) {
		X509 *ca;

		p = cptra_aspeed_sub_ca[i].der;
		ca = d2i_X509(NULL, &p, cptra_aspeed_sub_ca[i].len);
		if (ca && issued_by(idevid, ca))
			found = &cptra_aspeed_sub_ca[i];
		X509_free(ca);
	}

	X509_free(idevid);
	ERR_clear_error();
	return found;
}

/* Check that each certificate is signed by the one before; keep the leaf's key */
static int verify(const uint8_t *certs, size_t size, EVP_PKEY **leaf_key)
{
	const uint8_t *p = certs, *end = certs + size;
	X509 *prev = NULL, *cert;
	int count = 0, ret = 0;

	while (p < end) {
		char name[128];

		cert = count < MAX_CERTS ? d2i_X509(NULL, &p, end - p) : NULL;
		if (!cert) {
			log_err("certificate %d cannot be parsed", count);
			ret = -EBADMSG;
			break;
		}
		X509_NAME_oneline(X509_get_subject_name(cert), name, sizeof(name));
		log_dbg("  certificate %d: %s", count, name);
		if (!issued_by(cert, prev ? prev : cert)) {
			log_err("certificate %d (%s) is not signed by its issuer", count, name);
			X509_free(cert);
			ret = -EKEYREJECTED;
			break;
		}
		X509_free(prev);
		prev = cert;
		count++;
	}

	if (!ret)
		*leaf_key = X509_get_pubkey(prev);
	X509_free(prev);
	ERR_clear_error();
	return ret ? ret : (*leaf_key ? 0 : -EBADMSG);
}

int cert_chain_build(enum dpe_profile profile, struct cert_chain *chain)
{
	static uint8_t devid[CPTRA_CERT_MAX], leaf[CPTRA_CERT_MAX];
	const char *name = profile == DPE_MLDSA87 ? "ML-DSA-87" : "ECDSA P-384";
	const struct cptra_ca_cert *sub_ca = NULL;
	const uint8_t *root = cptra_aspeed_root_ca_der;
	uint32_t root_size = cptra_aspeed_root_ca_der_len;
	/* Length(2) and Reserved(2), or a 32-bit Length: the same bytes below 64 KB */
	struct builder b = { .max = UINT16_MAX };
	uint8_t hash[HASH_SIZE];
	size_t devid_size, leaf_size;
	uint32_t length;
	int ret;

	memset(chain, 0, sizeof(*chain));

	ret = cptra_get_cert_chain(profile, devid, &devid_size);
	if (ret)
		return ret;

	if (profile == DPE_MLDSA87) {
		root = cptra_pq_root_ca_der;
		root_size = cptra_pq_root_ca_der_len;
		if (devid_size == 0) {
			log_warn("Caliptra has no PQ.DevID certificate");
			return -ENOENT;
		}
	} else {
		sub_ca = find_sub_ca(devid, devid_size);
		if (!sub_ca) {
			log_err("no ASPEED sub CA issued this part's IDevID certificate, "
				"or Caliptra does not hold one");
			return -ENOENT;
		}
	}

	ret = cptra_get_leaf(profile, leaf, &leaf_size);
	if (ret)
		return ret;

	b.buf = calloc(1, b.max);
	if (!b.buf)
		return -ENOMEM;

	if (EVP_Digest(root, root_size, hash, NULL, EVP_sha384(), NULL) != 1) {
		ret = -EIO;
		goto fail;
	}

	b.size = sizeof(length);
	if (append(&b, hash, sizeof(hash)) || append(&b, root, root_size) ||
	    (sub_ca && append(&b, sub_ca->der, sub_ca->len)) ||
	    append(&b, devid, devid_size) || append(&b, leaf, leaf_size)) {
		ret = -EMSGSIZE;
		goto fail;
	}
	length = b.size;
	memcpy(b.buf, &length, sizeof(length));

	ret = verify(b.buf + sizeof(length) + HASH_SIZE, b.size - sizeof(length) - HASH_SIZE,
		     &chain->leaf_key);
	if (ret)
		goto fail;

	chain->data = b.buf;
	chain->size = b.size;
	log_info("%s certificate chain: %zu bytes%s%s", name, b.size,
		 sub_ca ? ", IDevID issued by " : "", sub_ca ? sub_ca->name : "");
	return 0;
fail:
	log_err("cannot build the %s certificate chain: %s", name, strerror(-ret));
	free(b.buf);
	return ret;
}

void cert_chain_free(struct cert_chain *chain)
{
	free(chain->data);
	EVP_PKEY_free(chain->leaf_key);
	memset(chain, 0, sizeof(*chain));
}
