#!/bin/sh
# Host tests for the C protocol core (same sources as the Vita build).
set -e
cd "$(dirname "$0")/.."
gcc -O2 -Wall -Wextra -Isrc tests/test_proto.c src/muse_crypto.c src/muse_proto.c -o /tmp/muse_test_proto
/tmp/muse_test_proto
