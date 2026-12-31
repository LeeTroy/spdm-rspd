/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#pragma once

#include <stdbool.h>
#include <syslog.h>

/* Highest syslog level printed: LOG_INFO by default, LOG_DEBUG with -v */
extern int log_level;

/* Prints to stderr with the "<N>" priority prefix journald understands */
void log_print(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#define log_err(...)	log_print(LOG_ERR, __VA_ARGS__)
#define log_warn(...)	log_print(LOG_WARNING, __VA_ARGS__)
#define log_info(...)	log_print(LOG_INFO, __VA_ARGS__)
#define log_dbg(...)	log_print(LOG_DEBUG, __VA_ARGS__)

/*
 * For problems a remote peer can cause at will: true for the 1st, 2nd, 4th,
 * 8th, ... occurrence, so that they cannot flood the log.
 */
static inline bool log_sparse(unsigned int *count)
{
	unsigned int n = ++*count;

	return (n & (n - 1)) == 0;
}
