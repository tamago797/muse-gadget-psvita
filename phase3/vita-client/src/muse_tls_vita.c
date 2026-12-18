/* Vita TLS transport: mbedtls over a BSD socket (SceNet).
 * Certificate verification is always MBEDTLS_SSL_VERIFY_REQUIRED
 * against a PEM CA bundle; if the bundle cannot be loaded the
 * connection fails closed. There is no insecure fallback.
 *
 * CA bundle lookup order (first that loads wins):
 *   ux0:/data/muse/cacert.pem   (user-updatable override)
 *   app0:/cacert.pem            (bundled Mozilla roots, see README)
 */
#ifdef __vita__
#include "muse_transport.h"
#include "muse_platform.h"
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psp2/kernel/rng.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

typedef struct {
    int fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context entropy;
    int ssl_ready;
    char ca_path[256];
} tls_ctx;

/* Entropy source backed by the Vita kernel RNG. */
static int vita_entropy(void *data, unsigned char *out, size_t len,
                        size_t *olen) {
    (void)data;
    if (sceKernelGetRandomNumber(out, len) != 0) return -1;
    *olen = len;
    return 0;
}

static int load_ca(tls_ctx *c) {
    static const char *candidates[] = {
        "ux0:/data/muse/cacert.pem",
        "app0:/cacert.pem",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(*candidates); i++) {
        const char *path = c->ca_path[0] && i == 0 ? c->ca_path
                                                   : candidates[i];
        char *pem = NULL;
        size_t len = 0;
        if (muse_file_read(path, &pem, &len) != 0) continue;
        int rc = mbedtls_x509_crt_parse(&c->cacert, (uint8_t *)pem,
                                        len + 1);
        free(pem);
        if (rc >= 0) return 0;
        mbedtls_x509_crt_free(&c->cacert);
        mbedtls_x509_crt_init(&c->cacert);
    }
    return -1;
}

/* BIO callbacks over the BSD socket. */
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    tls_ctx *c = ctx;
    int n = send(c->fd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}
static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    tls_ctx *c = ctx;
    int n = recv(c->fd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0) return MBEDTLS_ERR_SSL_CONN_EOF;
    return n;
}
static int bio_recv_timeout(void *ctx, unsigned char *buf, size_t len,
                            uint32_t timeout_ms) {
    tls_ctx *c = ctx;
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int n = recv(c->fd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_TIMEOUT;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0) return MBEDTLS_ERR_SSL_CONN_EOF;
    return n;
}

static int tls_connect(muse_transport *t, const char *host, int port,
                       int use_tls, int timeout_ms, char *err_out,
                       size_t err_cap) {
    tls_ctx *c = t->ctx;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        if (err_out) snprintf(err_out, err_cap, "DNS failed");
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0) {
        if (err_out) snprintf(err_out, err_cap, "connect failed");
        close(fd);
        return -1;
    }
    c->fd = fd;
    if (!use_tls) return 0; /* only for completeness; API/WS are TLS */

    mbedtls_entropy_init(&c->entropy);
    mbedtls_entropy_add_source(&c->entropy, vita_entropy, NULL, 32,
                               MBEDTLS_ENTROPY_SOURCE_STRONG);
    mbedtls_ctr_drbg_init(&c->drbg);
    if (mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func,
                              &c->entropy, NULL, 0) != 0)
        goto fail;
    mbedtls_x509_crt_init(&c->cacert);
    if (load_ca(c) != 0) {
        if (err_out) snprintf(err_out, err_cap, "CA bundle missing");
        goto fail;
    }
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    if (mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        goto fail;
    mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&c->conf, &c->cacert, NULL);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t)timeout_ms);
    if (mbedtls_ssl_setup(&c->ssl, &c->conf) != 0) goto fail;
    if (mbedtls_ssl_set_hostname(&c->ssl, host) != 0) goto fail;
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, bio_recv_timeout);
    int hrc;
    while ((hrc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (hrc != MBEDTLS_ERR_SSL_WANT_READ &&
            hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (err_out) snprintf(err_out, err_cap, "TLS handshake failed");
            goto fail;
        }
    }
    if (mbedtls_ssl_get_verify_result(&c->ssl) != 0) {
        if (err_out) snprintf(err_out, err_cap, "cert verify failed");
        goto fail;
    }
    c->ssl_ready = 1;
    return 0;
fail:
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    return -1;
}

static int tls_read(muse_transport *t, uint8_t *buf, size_t cap,
                    int timeout_ms) {
    tls_ctx *c = t->ctx;
    if (!c->ssl_ready) {
        struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int n = recv(c->fd, buf, cap, 0);
        if (n < 0)
            return (errno == EAGAIN || errno == EWOULDBLOCK)
                       ? MUSE_TPORT_TIMEOUT
                       : MUSE_TPORT_ERR;
        return n;
    }
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t)timeout_ms);
    int n = mbedtls_ssl_read(&c->ssl, buf, cap);
    if (n == MBEDTLS_ERR_SSL_TIMEOUT || n == MBEDTLS_ERR_SSL_WANT_READ)
        return MUSE_TPORT_TIMEOUT;
    if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ||
        n == MBEDTLS_ERR_SSL_CONN_EOF)
        return 0;
    if (n < 0) return MUSE_TPORT_ERR;
    return n;
}

static int tls_write(muse_transport *t, const uint8_t *buf, size_t len,
                     int timeout_ms) {
    tls_ctx *c = t->ctx;
    (void)timeout_ms;
    if (!c->ssl_ready) {
        int n = send(c->fd, buf, len, 0);
        return n < 0 ? MUSE_TPORT_ERR : n;
    }
    int n = mbedtls_ssl_write(&c->ssl, buf, len);
    if (n == MBEDTLS_ERR_SSL_WANT_WRITE) return MUSE_TPORT_TIMEOUT;
    return n < 0 ? MUSE_TPORT_ERR : n;
}

static void tls_close(muse_transport *t) {
    tls_ctx *c = t->ctx;
    if (c->ssl_ready) {
        mbedtls_ssl_close_notify(&c->ssl);
        mbedtls_ssl_free(&c->ssl);
        mbedtls_ssl_config_free(&c->conf);
        mbedtls_x509_crt_free(&c->cacert);
        mbedtls_ctr_drbg_free(&c->drbg);
        mbedtls_entropy_free(&c->entropy);
        c->ssl_ready = 0;
    }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

muse_transport *muse_tls_transport_create(const char *ca_path) {
    muse_transport *t = calloc(1, sizeof(*t));
    tls_ctx *c = calloc(1, sizeof(*c));
    if (!t || !c) { free(t); free(c); return NULL; }
    c->fd = -1;
    if (ca_path) snprintf(c->ca_path, sizeof(c->ca_path), "%s", ca_path);
    t->ctx = c;
    t->connect = tls_connect;
    t->read = tls_read;
    t->write = tls_write;
    t->close = tls_close;
    return t;
}

void muse_tls_transport_destroy(muse_transport *t) {
    if (!t) return;
    tls_close(t);
    free(t->ctx);
    free(t);
}
#endif /* __vita__ */
