#!/bin/sh
# Host tests (same protocol/link sources as the Vita build).
# jansson is vendored under third_party/ for the host build; the
# Vita build links the vdpm jansson package (same version).
set -e
cd "$(dirname "$0")/.."
JANSSON_SRC="third_party/jansson/src"
gcc -O2 -Wall -Wextra -Isrc \
    tests/test_proto.c src/muse_crypto.c src/muse_proto.c \
    -o /tmp/muse_test_proto
/tmp/muse_test_proto
# vendored jansson: third-party, compile without our warnings
JANSSON_OBJS=""
for f in "$JANSSON_SRC"/*.c; do
    obj="/tmp/$(basename "$f" .c).o"
    gcc -O2 -w -DHAVE_CONFIG_H -I"$JANSSON_SRC" -c "$f" -o "$obj"
    JANSSON_OBJS="$JANSSON_OBJS $obj"
done
gcc -O2 -Wall -Wextra -Isrc -I"$JANSSON_SRC" \
    tests/test_link.c \
    src/muse_crypto.c src/muse_proto.c src/muse_platform.c \
    src/muse_store.c src/muse_transport.c src/muse_http.c \
    src/muse_ws.c src/muse_api.c src/muse_link.c \
    $JANSSON_OBJS \
    -o /tmp/muse_test_link -lm
/tmp/muse_test_link
