/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 ASPEED Technology Inc.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "cptra_ipc.h"
#include "log.h"
#include "mctp.h"

/* ABI of drivers/soc/aspeed/aspeed-mbox.c, which has no uapi header */
#define ASPEED_MBOX_IOCTL_CAPS	_IOR('X', 0, uint32_t[4])
#define ASPEED_MBOX_IOCTL_SEND	_IOW('X', 1, uint32_t[8])
#define ASPEED_MBOX_IOCTL_RECV	_IOR('X', 2, uint32_t[8])

/* DRAM as seen by the CA35 and by the 32-bit bootmcu */
#define CA35_DRAM_BASE		0x400000000ULL
#define BOOTMCU_DRAM_BASE	0x80000000ULL
#define BOOTMCU_DRAM_SIZE	0x80000000ULL

/* The slowest command, an ML-DSA-87 signature, was seen to take 2.5 s */
#define RESPONSE_TIMEOUT_MS	10000

/*
 * The driver copies straight between the caller's buffer and shared memory
 * mapped as device memory, which must not see unaligned accesses. Aligned
 * bounce buffers and rounded sizes guarantee that.
 */
#define SHMEM_ALIGN		64
#define ROUND_UP(n)		(((n) + SHMEM_ALIGN - 1) & ~(size_t)(SHMEM_ALIGN - 1))

static int mbox_fd = -1;
static uint32_t in_addr, out_addr;	/* Shared memory as seen by the bootmcu */
static size_t in_max, out_max;
static void *in_buf, *out_buf;
static bool response_owed;		/* A command timed out; its response may still come */

static int to_bootmcu_addr(uint32_t phys_shr8, uint32_t size, uint32_t *addr)
{
	uint64_t phys = (uint64_t)phys_shr8 << 8;

	if (phys < CA35_DRAM_BASE || size > BOOTMCU_DRAM_SIZE ||
	    phys - CA35_DRAM_BASE > BOOTMCU_DRAM_SIZE - size)
		return -ERANGE;

	*addr = (uint32_t)(phys - CA35_DRAM_BASE + BOOTMCU_DRAM_BASE);
	return 0;
}

int cptra_ipc_open(const char *dev)
{
	uint32_t caps[4];
	int ret;

	if (mbox_fd >= 0)
		return 0;

	mbox_fd = open(dev, O_RDWR | O_CLOEXEC);
	if (mbox_fd < 0) {
		ret = -errno;
		log_err("cannot open %s: %s", dev, strerror(-ret));
		return ret;
	}

	if (ioctl(mbox_fd, ASPEED_MBOX_IOCTL_CAPS, caps)) {
		ret = -errno;
		log_err("%s is not an ASPEED mailbox: %s", dev, strerror(-ret));
		goto fail;
	}

	if (to_bootmcu_addr(caps[0], caps[1], &in_addr) ||
	    to_bootmcu_addr(caps[2], caps[3], &out_addr)) {
		log_err("%s: shared memory is outside the bootmcu's DRAM window", dev);
		ret = -ERANGE;
		goto fail;
	}

	in_max = caps[1] & ~(size_t)(SHMEM_ALIGN - 1);
	out_max = caps[3] & ~(size_t)(SHMEM_ALIGN - 1);
	if (posix_memalign(&in_buf, SHMEM_ALIGN, in_max) ||
	    posix_memalign(&out_buf, SHMEM_ALIGN, out_max)) {
		ret = -ENOMEM;
		goto fail;
	}

	response_owed = false;
	log_dbg("%s: bootmcu addresses in 0x%08x, out 0x%08x", dev, in_addr, out_addr);
	return 0;
fail:
	cptra_ipc_close();
	return ret;
}

void cptra_ipc_close(void)
{
	if (mbox_fd >= 0)
		close(mbox_fd);
	mbox_fd = -1;
	free(in_buf);
	free(out_buf);
	in_buf = NULL;
	out_buf = NULL;
}

/* Wait for the bootmcu's answer, whose first word is the command's result */
static int wait_response(uint32_t msg[8])
{
	int64_t deadline = now_ms() + RESPONSE_TIMEOUT_MS;

	for (;;) {
		struct pollfd pfd = { .fd = mbox_fd, .events = POLLIN };
		int64_t left = deadline - now_ms();

		if (left <= 0)
			return -ETIMEDOUT;
		if (poll(&pfd, 1, (int)left) < 0 && errno != EINTR)
			return -errno;
		if (!(pfd.revents & POLLIN))
			continue;
		if (ioctl(mbox_fd, ASPEED_MBOX_IOCTL_RECV, msg) == 0)
			return 0;
		if (errno != EAGAIN && errno != EINTR)
			return -errno;
	}
}

static int send_command(uint32_t msg[8])
{
	int64_t deadline = now_ms() + RESPONSE_TIMEOUT_MS;

	/* EBUSY: the bootmcu has not taken the previous message yet */
	while (ioctl(mbox_fd, ASPEED_MBOX_IOCTL_SEND, msg) < 0) {
		if (errno != EBUSY && errno != EINTR)
			return -errno;
		if (now_ms() >= deadline)
			return -EBUSY;
		usleep(1000);
	}

	return 0;
}

static int transfer_locked(uint32_t cmd, const void *in, size_t in_size,
			   void *out, size_t out_size)
{
	uint32_t msg[8];
	ssize_t len;
	int ret;

	/*
	 * Responses carry no identifier. After a timeout, take the overdue one
	 * off the channel before sending anything else.
	 */
	if (response_owed) {
		ret = wait_response(msg);
		if (ret)
			return ret;
		response_owed = false;
	}
	while (ioctl(mbox_fd, ASPEED_MBOX_IOCTL_RECV, msg) == 0)
		log_dbg("discarding a stale Caliptra IPC response");

	if (in_size) {
		memset(in_buf, 0, ROUND_UP(in_size));
		memcpy(in_buf, in, in_size);
		len = write(mbox_fd, in_buf, ROUND_UP(in_size));
		if (len != (ssize_t)ROUND_UP(in_size))
			return len < 0 ? -errno : -EIO;
	}

	memset(msg, 0, sizeof(msg));
	msg[0] = cmd;
	msg[1] = in_addr;
	msg[2] = out_addr;
	ret = send_command(msg);
	if (ret)
		return ret;

	ret = wait_response(msg);
	if (ret) {
		response_owed = ret == -ETIMEDOUT;
		return ret;
	}
	if (msg[0]) {
		log_dbg("Caliptra command %u: bootmcu returned 0x%x", cmd, msg[0]);
		return -EIO;
	}

	len = read(mbox_fd, out_buf, ROUND_UP(out_size));
	if (len != (ssize_t)ROUND_UP(out_size))
		return len < 0 ? -errno : -EIO;
	memcpy(out, out_buf, out_size);

	return 0;
}

int cptra_ipc_transfer(enum cptra_ipc_cmd cmd, const void *in, size_t in_size,
		       void *out, size_t out_size)
{
	int ret;

	if (mbox_fd < 0)
		return -ENODEV;
	if (ROUND_UP(in_size) > in_max || ROUND_UP(out_size) > out_max)
		return -EMSGSIZE;

	/* One shared memory for all users: keep other cooperating programs out */
	while (flock(mbox_fd, LOCK_EX)) {
		if (errno != EINTR)
			return -errno;
	}
	ret = transfer_locked(cmd, in, in_size, out, out_size);
	flock(mbox_fd, LOCK_UN);

	if (ret)
		log_err("Caliptra command %u failed: %s", cmd, strerror(-ret));
	return ret;
}
