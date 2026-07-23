#!/bin/sh
# Build the TA-invocation benchmark CA.
#
# Uses the buildroot aarch64 toolchain; its default sysroot already has
# tee_client_api.h and libteec, so no -I/-L is needed.
set -e

CC=<PATH_TO_AARCH64_CC>  # e.g. <BUILDROOT_HOST>/bin/aarch64-buildroot-linux-gnu-gcc
DIR=$(dirname "$0")

# -no-pie: fixed load address so the marker symbols sit at stable
# addresses for the Iris breakpoints in read_icount.py.
"$CC" -O2 -Wall -no-pie "$DIR/ta_invoke_bench.c" -lteec -o "$DIR/ta_invoke_bench"

echo "built: $DIR/ta_invoke_bench"
file "$DIR/ta_invoke_bench"
