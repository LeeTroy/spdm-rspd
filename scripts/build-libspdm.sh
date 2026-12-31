#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 ASPEED Technology Inc.
#
# Build libspdm with its own CMake files, for meson.build:
#   build-libspdm.sh <source> <build dir> <output dir> <jobs> <libs> [cmake args]
# <libs> is a comma separated list. The libraries and OpenSSL's libcrypto.a are
# copied to <output dir>, as Meson cannot refer to files deeper in the tree.
set -eu

src=$1 build=$2 out=$3 jobs=$4 libs=$(echo "$5" | tr ',' ' ')
shift 5

# libspdm builds OpenSSL with make, so use that throughout
cmake -G "Unix Makefiles" -S "$src" -B "$build" "$@"
# shellcheck disable=SC2086 # one argument per library
cmake --build "$build" --parallel "$jobs" --target $libs

for lib in $libs; do
	cp "$build/lib/lib$lib.a" "$out/"
done
cp "$build/os_stub/openssllib/openssl-install/lib/libcrypto.a" "$out/"
touch "$out/libspdm.stamp"
