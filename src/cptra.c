/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "cptra.h"
#include "cptra_ipc.h"
#include "log.h"

#define DPE_COMMAND_MAGIC	0x44504543
#define DPE_RESPONSE_MAGIC	0x44504552
#define DPE_SIGN		0x0a
#define DPE_GET_CERT_CHAIN	0x10

struct dpe_cmd_hdr {
	uint32_t magic, cmd, profile;
};

struct dpe_rsp_hdr {
	uint32_t magic, status, profile;
};

/* INVOKE_DPE_COMMAND and INVOKE_DPE_MLDSA87_COMMAND differ only in size */
struct dpe_request {
	uint32_t data_size;
	uint8_t data[512];
};
#define DPE_REQUEST_SIZE_P384	(4 + 256)
#define DPE_REQUEST_SIZE_MLDSA	(4 + 512)

struct dpe_response {
	uint32_t chksum, fips_status, data_size;
	uint8_t data[25168];
};
#define DPE_RESPONSE_SIZE_P384	(12 + 8192)
#define DPE_RESPONSE_SIZE_MLDSA	(12 + 25168)

struct dpe_get_chain_req {
	struct dpe_cmd_hdr hdr;
	uint32_t offset, size;
};

struct dpe_get_chain_rsp {
	struct dpe_rsp_hdr hdr;
	uint32_t size;
	uint8_t cert_chain[2048];
};

struct dpe_sign_req {
	struct dpe_cmd_hdr hdr;
	uint8_t handle[16];
	uint8_t label[48];
	uint32_t flags;
	uint8_t tbs[MLDSA87_MU_SIZE];	/* 48-byte digest for P-384 */
};

struct dpe_sign_rsp {
	struct dpe_rsp_hdr hdr;
	uint8_t handle[16];
	uint8_t sig[MLDSA87_SIG_SIZE];
};

struct certify_key_req {
	uint32_t flags;
	uint8_t req[72];
};

struct certify_key_rsp {
	uint32_t chksum, fips_status, size;
	uint8_t data[25152];
};
#define CERTIFY_RSP_SIZE_P384	(12 + 6272)
#define CERTIFY_RSP_SIZE_MLDSA	(12 + 25152)

static_assert(sizeof(struct cptra_quote) == 8 + 32 * 48 + 32 + 48 + 128 + 96, "quote layout");
static_assert(sizeof(struct dpe_request) == DPE_REQUEST_SIZE_MLDSA, "DPE request layout");
static_assert(sizeof(struct dpe_response) == DPE_RESPONSE_SIZE_MLDSA, "DPE response layout");
static_assert(sizeof(struct certify_key_rsp) == CERTIFY_RSP_SIZE_MLDSA, "CertifyKey layout");
static_assert(offsetof(struct dpe_sign_req, tbs) == 80, "DPE Sign layout");

/* The daemon is single threaded, so one set of buffers is enough */
static struct dpe_request dpe_req;
static struct dpe_response dpe_rsp;
static struct certify_key_rsp certify_rsp;

static int check_dpe(const char *name, enum dpe_profile profile, const void *data)
{
	const struct dpe_rsp_hdr *hdr = data;

	if (hdr->magic == DPE_RESPONSE_MAGIC && hdr->status == 0 && hdr->profile == profile)
		return 0;

	log_err("DPE %s failed: magic 0x%08x status 0x%x profile %u", name,
		hdr->magic, hdr->status, hdr->profile);
	return -EIO;
}

/* Send the size-byte DPE command in dpe_req.data; the answer is in dpe_rsp.data */
static int invoke_dpe(const char *name, enum dpe_profile profile, uint32_t cmd, size_t size)
{
	struct dpe_cmd_hdr *hdr = (struct dpe_cmd_hdr *)dpe_req.data;
	bool pq = profile == DPE_MLDSA87;
	int ret;

	hdr->magic = DPE_COMMAND_MAGIC;
	hdr->cmd = cmd;
	hdr->profile = profile;
	dpe_req.data_size = size;

	ret = cptra_ipc_transfer(pq ? CPTRA_IPCCMD_INVOKE_DPE_MLDSA87_COMMAND :
				      CPTRA_IPCCMD_INVOKE_DPE_COMMAND,
				 &dpe_req, pq ? DPE_REQUEST_SIZE_MLDSA : DPE_REQUEST_SIZE_P384,
				 &dpe_rsp, pq ? DPE_RESPONSE_SIZE_MLDSA : DPE_RESPONSE_SIZE_P384);
	if (ret)
		return ret;
	if (dpe_rsp.fips_status) {
		log_err("DPE %s: FIPS status 0x%x", name, dpe_rsp.fips_status);
		return -EIO;
	}

	return check_dpe(name, profile, dpe_rsp.data);
}

int cptra_quote_pcrs(const uint8_t *nonce, struct cptra_quote *quote)
{
	uint8_t in[32] = { 0 };
	int ret;

	/*
	 * Caliptra hashes the nonce with its eight words in reverse order. Reverse
	 * them here, as aspeed-irot does, so that the quote's digest is a plain
	 * SHA384(PCR[0..31] || requester nonce).
	 */
	for (int i = 0; nonce && i < 8; i++)
		memcpy(&in[i * 4], &nonce[(7 - i) * 4], 4);

	ret = cptra_ipc_transfer(CPTRA_IPCCMD_QUOTE_PCRS, in, sizeof(in), quote, sizeof(*quote));
	if (ret)
		return ret;
	if (quote->fips_status) {
		log_err("QUOTE_PCRS: FIPS status 0x%x", quote->fips_status);
		return -EIO;
	}
	/* The IPC has no message identifiers: make sure this quote is ours */
	if (memcmp(quote->nonce, in, sizeof(in))) {
		log_err("QUOTE_PCRS returned another request's nonce");
		return -EBADMSG;
	}

	return 0;
}

int cptra_get_cert_chain(enum dpe_profile profile, uint8_t buf[CPTRA_CERT_MAX], size_t *size)
{
	struct dpe_get_chain_req *req = (struct dpe_get_chain_req *)dpe_req.data;
	const struct dpe_get_chain_rsp *rsp = (const struct dpe_get_chain_rsp *)dpe_rsp.data;
	size_t offset = 0;
	int ret;

	/* A page that is not full is the last one */
	do {
		memset(&dpe_req, 0, sizeof(dpe_req));
		req->offset = offset;
		req->size = sizeof(rsp->cert_chain);
		ret = invoke_dpe("GetCertificateChain", profile, DPE_GET_CERT_CHAIN, sizeof(*req));
		if (ret)
			return ret;
		if (rsp->size > sizeof(rsp->cert_chain) || rsp->size > CPTRA_CERT_MAX - offset)
			return -EBADMSG;
		memcpy(&buf[offset], rsp->cert_chain, rsp->size);
		offset += rsp->size;
	} while (rsp->size == sizeof(rsp->cert_chain));

	*size = offset;
	return 0;
}

int cptra_get_leaf(enum dpe_profile profile, uint8_t buf[CPTRA_CERT_MAX], size_t *size)
{
	/* All-zero request: default context, empty label, X.509 */
	const struct certify_key_req req = { 0 };
	bool pq = profile == DPE_MLDSA87;
	/* The certificate follows the header, context handle, public key and size */
	size_t pos = sizeof(struct dpe_rsp_hdr) + 16 + (pq ? MLDSA87_PUB_KEY_SIZE : 96);
	size_t max = (pq ? CERTIFY_RSP_SIZE_MLDSA : CERTIFY_RSP_SIZE_P384) - 12;
	uint32_t cert_size;
	int ret;

	ret = cptra_ipc_transfer(pq ? CPTRA_IPCCMD_CERTIFY_KEY_EXTENDED_MLDSA87 :
				      CPTRA_IPCCMD_CERTIFY_KEY_EXTENDED,
				 &req, sizeof(req), &certify_rsp, max + 12);
	if (ret)
		return ret;
	if (certify_rsp.fips_status) {
		log_err("CERTIFY_KEY_EXTENDED: FIPS status 0x%x", certify_rsp.fips_status);
		return -EIO;
	}
	ret = check_dpe("CertifyKey", profile, certify_rsp.data);
	if (ret)
		return ret;

	memcpy(&cert_size, &certify_rsp.data[pos], sizeof(cert_size));
	pos += sizeof(cert_size);
	if (cert_size == 0 || cert_size > max - pos || cert_size > CPTRA_CERT_MAX)
		return -EBADMSG;

	memcpy(buf, &certify_rsp.data[pos], cert_size);
	*size = cert_size;
	return 0;
}

/* Default context and empty label, the key cptra_get_leaf() certifies */
static int dpe_sign(enum dpe_profile profile, const uint8_t *tbs, size_t tbs_size,
		    uint8_t *sig, size_t sig_size)
{
	struct dpe_sign_req *req = (struct dpe_sign_req *)dpe_req.data;
	int ret;

	memset(&dpe_req, 0, sizeof(dpe_req));
	memcpy(req->tbs, tbs, tbs_size);
	ret = invoke_dpe("Sign", profile, DPE_SIGN, offsetof(struct dpe_sign_req, tbs) + tbs_size);
	if (ret)
		return ret;

	memcpy(sig, ((const struct dpe_sign_rsp *)dpe_rsp.data)->sig, sig_size);
	return 0;
}

int cptra_sign_p384(const uint8_t digest[P384_DIGEST_SIZE], uint8_t sig[P384_SIG_SIZE])
{
	return dpe_sign(DPE_P384_SHA384, digest, P384_DIGEST_SIZE, sig, P384_SIG_SIZE);
}

int cptra_sign_mldsa87(const uint8_t mu[MLDSA87_MU_SIZE], uint8_t sig[MLDSA87_SIG_SIZE])
{
	return dpe_sign(DPE_MLDSA87, mu, MLDSA87_MU_SIZE, sig, MLDSA87_SIG_SIZE);
}

int cptra_get_pq_pub_key(uint8_t pub_key[MLDSA87_PUB_KEY_SIZE])
{
	static struct {
		uint32_t chksum, fips_status;
		uint8_t pub_key[MLDSA87_PUB_KEY_SIZE];
	} rsp;

	if (cptra_ipc_transfer(CPTRA_IPCCMD_GET_PQ_INFO, NULL, 0, &rsp, sizeof(rsp)) ||
	    rsp.fips_status)
		return -ENODEV;

	memcpy(pub_key, rsp.pub_key, MLDSA87_PUB_KEY_SIZE);
	return 0;
}
