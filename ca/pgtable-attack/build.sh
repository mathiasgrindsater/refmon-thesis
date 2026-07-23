#!/bin/sh
# Build the page-table attack CA (drives pgtable_attack syscall).
set -e

CC=<PATH_TO_AARCH64_CC>  # e.g. <BUILDROOT_HOST>/bin/aarch64-buildroot-linux-gnu-gcc
DIR=$(dirname "$0")

"$CC" -O2 -Wall -no-pie "$DIR/pgtable_attack_ca.c" -lteec -o "$DIR/pgtable_attack_ca"

echo "built: $DIR/pgtable_attack_ca"
file "$DIR/pgtable_attack_ca"
