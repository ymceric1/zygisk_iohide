#!/bin/sh
# Build static aarch64 iohide_daemon (and the test target) with musl-gcc.
# Does not use libbpf/libelf.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
V3=$(CDPATH= cd -- "$HERE/.." && pwd)
BUILD="$V3/build"

mkdir -p "$BUILD"

KERNEL_INC="-idirafter /usr/include -idirafter /usr/include/aarch64-linux-gnu"
CFLAGS="-static -O2 -Wall -Wextra $KERNEL_INC -I$V3/src -I$HERE"

echo "musl-gcc $CFLAGS -o $BUILD/iohide_daemon ..."
musl-gcc $CFLAGS -o "$BUILD/iohide_daemon" \
    "$HERE/main.c" "$HERE/btf.c" "$HERE/loader.c" \
    "$HERE/config.c" "$HERE/log.c" "$HERE/util.c"

echo "musl-gcc -static -O2 -Wall -Wextra -o $HERE/dtest_target ..."
musl-gcc -static -O2 -Wall -Wextra -o "$HERE/dtest_target" "$HERE/test_target.c"

chmod 0755 "$BUILD/iohide_daemon" "$HERE/dtest_target"
file "$BUILD/iohide_daemon" "$HERE/dtest_target"
