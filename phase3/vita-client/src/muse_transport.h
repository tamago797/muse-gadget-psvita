/* Byte-stream transport abstraction.
 *
 * Vita implementation: mbedtls TLS over a BSD socket
 * (muse_tls_vita.c), certificate verification always on.
 * Host tests inject a scripted fake transport, so the HTTP, WS,
 * API and link state-machine code is identical on both.
 *
 * read() returns >0 bytes, 0 on orderly EOF, MUSE_TPORT_TIMEOUT on
 * timeout (retryable), MUSE_TPORT_ERR on failure. write() returns
 * bytes written or MUSE_TPORT_ERR; callers loop.
 */
#ifndef MUSE_TRANSPORT_H
#define MUSE_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_TPORT_ERR (-1)
#define MUSE_TPORT_TIMEOUT (-2)

typedef struct muse_transport muse_transport;
struct muse_transport {
    void *ctx;
    /* Connect to host:port. use_tls != 0 wraps in TLS with SNI and
     * certificate verification against server_name (== host here).
     * Returns 0 on success; on failure *err_out (if given) gets a
     * short static/owned-by-caller-buffer description without any
     * credential material. */
    int (*connect)(muse_transport *t, const char *host, int port,
                   int use_tls, int timeout_ms, char *err_out,
                   size_t err_cap);
    int (*read)(muse_transport *t, uint8_t *buf, size_t cap,
                int timeout_ms);
    int (*write)(muse_transport *t, const uint8_t *buf, size_t len,
                 int timeout_ms);
    void (*close)(muse_transport *t);
};

/* Factory: creates a fresh transport per connection. */
typedef muse_transport *(*muse_transport_factory)(void *ctx);
typedef void (*muse_transport_destroy)(void *ctx, muse_transport *t);

/* Vita mbedtls transport (muse_tls_vita.c). ca_path is a PEM bundle
 * file; verification fails closed if it cannot be loaded.
 * Only available in the Vita build. */
#ifdef __vita__
muse_transport *muse_tls_transport_create(const char *ca_path);
void muse_tls_transport_destroy(muse_transport *t);
#endif

/* Write all bytes or fail. Returns 0 / MUSE_TPORT_ERR. */
int muse_transport_write_all(muse_transport *t, const uint8_t *buf,
                             size_t len, int timeout_ms);

#ifdef __cplusplus
}
#endif
#endif
