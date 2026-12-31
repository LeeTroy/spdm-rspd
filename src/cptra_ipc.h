/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/*
 * Caliptra mailbox commands through the bootmcu, over the "aspeed,aspeed-mbox"
 * client device. The values are the bootmcu's enum cptra_ipc_cmd.
 */
enum cptra_ipc_cmd {
	CPTRA_IPCCMD_QUOTE_PCRS = 8,
	CPTRA_IPCCMD_INVOKE_DPE_COMMAND = 15,
	CPTRA_IPCCMD_CERTIFY_KEY_EXTENDED = 23,
	CPTRA_IPCCMD_INVOKE_DPE_MLDSA87_COMMAND = 37,
	CPTRA_IPCCMD_GET_PQ_INFO = 41,
	CPTRA_IPCCMD_CERTIFY_KEY_EXTENDED_MLDSA87 = 43,
};

#define CPTRA_IPC_DEFAULT_DEV	"/dev/431880000.mbox-bootmcu-1"

/* All functions return 0 or a negative errno */
int cptra_ipc_open(const char *dev);
void cptra_ipc_close(void);

/*
 * Run one command. The bootmcu reads and writes whole structures, so in_size
 * and out_size must be the full size of the command's request and response.
 */
int cptra_ipc_transfer(enum cptra_ipc_cmd cmd, const void *in, size_t in_size,
		       void *out, size_t out_size);
