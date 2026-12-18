/* Vita TLS transport: mbedtls over a BSD socket (SceNet).
 * Certificate verification is always MBEDTLS_SSL_VERIFY_REQUIRED
 * against a PEM CA bundle; if the bundle cannot be loaded the
 * connection fails closed. There is no insecure fallback.
 *
 * CA bundle lookup order (first that loads wins):
 *   ux0:/data/muse/cacert.pem   (user-updatable override)
 *   app0:/cacert.pem            (bundled Mozilla roots, see README)
 *
 * Every failure path fills err_out with a short diagnostic that
 * includes the failing stage and the platform/mbedtls error code,
 * e.g. "DNS failed for api.muse.ai (resolver=0x... gai=-2)" or
 * "TLS handshake failed (-0x7780 api.muse.ai)". err_out never
 * contains credential material; it is shown in the UI detail line
 * and written to ux0:/data/muse/link.log.
 *
 * DNS: sceNetResolverStartNtoa (the native Vita resolver, as in
 * the VitaSDK net samples) is tried first; newlib getaddrinfo is
 * the fallback and its results are tried in order. The previous
 * build relied on getaddrinfo alone and reported a bare HTTP 0.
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
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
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
    int ssl_inited, conf_inited, cacert_inited;
    int drbg_inited, entropy_inited;
    char ca_path[256];
} tls_ctx;

static void set_err(char *err_out, size_t err_cap, const char *fmt, ...) {
    if (!err_out || !err_cap) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err_out, err_cap, fmt, ap);
    va_end(ap);
}

/* Entropy source backed by the Vita kernel RNG.
 * sceKernelGetRandomNumber accepts at most 64 bytes per call
 * (psp2/kernel/rng.h: "64 bytes maximum", 0 on success, <0 on
 * error), while mbedtls entropy gathering requests larger blocks,
 * so fill in <=32-byte chunks. The last kernel return code is kept
 * for the seed-failure diagnostic. */
static int g_last_rng_rc = 0;
static int vita_entropy(void *data, unsigned char *out, size_t len,
                        size_t *olen) {
    (void)data;
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 32) chunk = 32;
        int rc = sceKernelGetRandomNumber(out + done, chunk);
        if (rc != 0) {
            g_last_rng_rc = rc;
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        done += chunk;
    }
    *olen = len;
    return 0;
}

/* Returns 0 on success. On failure *diag describes the last
 * candidate tried (read vs parse), for err_out. */
static int load_ca(tls_ctx *c, char *diag, size_t diag_cap) {
    static const char *candidates[] = {
        "ux0:/data/muse/cacert.pem",
        "app0:/cacert.pem",
    };
    if (diag && diag_cap) diag[0] = 0;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(*candidates); i++) {
        const char *path = c->ca_path[0] && i == 0 ? c->ca_path
                                                   : candidates[i];
        char *pem = NULL;
        size_t len = 0;
        if (muse_file_read(path, &pem, &len) != 0) {
            if (diag) snprintf(diag, diag_cap, "%s unreadable", path);
            continue;
        }
        int rc = mbedtls_x509_crt_parse(&c->cacert, (uint8_t *)pem,
                                        len + 1);
        free(pem);
        if (rc >= 0) return 0;
        if (diag) snprintf(diag, diag_cap, "%s parse rc=%d", path, rc);
        mbedtls_x509_crt_free(&c->cacert);
        mbedtls_x509_crt_init(&c->cacert);
    }
    return -1;
}

/* BIO callbacks over the BSD socket. Vita sockets report errors
 * via sceNetErrnoLoc(); newlib errno may not mirror them, so
 * check both for would-block. */
static int sock_would_block(void) {
    int e = errno;
    int *se = sceNetErrnoLoc();
    int s = se ? *se : 0;
    return e == EAGAIN || e == EWOULDBLOCK ||
           s == SCE_NET_EAGAIN || s == SCE_NET_EWOULDBLOCK;
}
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    tls_ctx *c = ctx;
    int n = send(c->fd, buf, len, 0);
    if (n < 0) {
        if (sock_would_block()) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}
static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    tls_ctx *c = ctx;
    int n = recv(c->fd, buf, len, 0);
    if (n < 0) {
        if (sock_would_block()) return MBEDTLS_ERR_SSL_WANT_READ;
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
        if (sock_would_block()) return MBEDTLS_ERR_SSL_TIMEOUT;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0) return MBEDTLS_ERR_SSL_CONN_EOF;
    return n;
}

static void set_timeouts(int fd, int timeout_ms) {
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int last_sock_errno(void) {
    int *se = sceNetErrnoLoc();
    if (se && *se) return *se;
    return errno;
}

/* Resolve + connect. Returns fd >= 0 or -1 with err_out filled. */
static int tcp_connect(const char *host, int port, int timeout_ms,
                       char *err_out, size_t err_cap) {
    /* Wi-Fi must be up (DHCP done) before DNS/connect can work;
     * report it distinctly instead of a misleading DNS failure. */
    int state = -1;
    int nrc = sceNetCtlInetGetState(&state);
    if (nrc < 0 || state != SCE_NETCTL_STATE_CONNECTED) {
        set_err(err_out, err_cap,
                "Wi-Fi not connected (netctl rc=0x%x state=%d)",
                (unsigned)nrc, state);
        return -1;
    }

    int resolver_rc = 0, gai_rc = 0, connect_errno = 0;

    /* 1) Native Vita resolver. */
    SceNetInAddr addr;
    memset(&addr, 0, sizeof(addr));
    int rid = sceNetResolverCreate("muse", NULL, 0);
    if (rid >= 0) {
        /* timeout is in microseconds per VitaSDK samples (5s). */
        resolver_rc = sceNetResolverStartNtoa(
            rid, host, &addr, 5 * 1000 * 1000, 3, 0);
        sceNetResolverDestroy(rid);
    } else {
        resolver_rc = rid;
    }
    if (resolver_rc >= 0 && addr.s_addr != 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            set_err(err_out, err_cap, "socket failed (errno=%d)",
                    last_sock_errno());
            return -1;
        }
        set_timeouts(fd, timeout_ms);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = sceNetHtons((unsigned short)port);
        sin.sin_addr.s_addr = addr.s_addr;
        if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0)
            return fd;
        connect_errno = last_sock_errno();
        close(fd);
        /* fall through to getaddrinfo: another address may work */
    }

    /* 2) getaddrinfo fallback, trying every result in order. */
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    gai_rc = getaddrinfo(host, port_str, &hints, &res);
    if (gai_rc == 0 && res) {
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            int fd = socket(ai->ai_family, ai->ai_socktype,
                            ai->ai_protocol);
            if (fd < 0) continue;
            set_timeouts(fd, timeout_ms);
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
                freeaddrinfo(res);
                return fd;
            }
            connect_errno = last_sock_errno();
            close(fd);
        }
        freeaddrinfo(res);
        set_err(err_out, err_cap, "connect failed (%s:%d errno=%d)",
                host, port, connect_errno);
        return -1;
    }
    if (connect_errno) {
        set_err(err_out, err_cap, "connect failed (%s:%d errno=%d)",
                host, port, connect_errno);
        return -1;
    }
    set_err(err_out, err_cap, "DNS failed for %s (resolver=0x%x gai=%d)",
            host, (unsigned)resolver_rc, gai_rc);
    return -1;
}

static void tls_free_all(tls_ctx *c) {
    if (c->ssl_inited) { mbedtls_ssl_free(&c->ssl); c->ssl_inited = 0; }
    if (c->conf_inited) {
        mbedtls_ssl_config_free(&c->conf);
        c->conf_inited = 0;
    }
    if (c->cacert_inited) {
        mbedtls_x509_crt_free(&c->cacert);
        c->cacert_inited = 0;
    }
    if (c->drbg_inited) {
        mbedtls_ctr_drbg_free(&c->drbg);
        c->drbg_inited = 0;
    }
    if (c->entropy_inited) {
        mbedtls_entropy_free(&c->entropy);
        c->entropy_inited = 0;
    }
    c->ssl_ready = 0;
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

static int tls_connect(muse_transport *t, const char *host, int port,
                       int use_tls, int timeout_ms, char *err_out,
                       size_t err_cap) {
    tls_ctx *c = t->ctx;
    int fd = tcp_connect(host, port, timeout_ms, err_out, err_cap);
    if (fd < 0) return -1;
    c->fd = fd;
    if (!use_tls) return 0; /* only for completeness; API/WS are TLS */

    mbedtls_entropy_init(&c->entropy);
    c->entropy_inited = 1;
    mbedtls_entropy_add_source(&c->entropy, vita_entropy, NULL, 32,
                               MBEDTLS_ENTROPY_SOURCE_STRONG);
    mbedtls_ctr_drbg_init(&c->drbg);
    c->drbg_inited = 1;
    int rc = mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func,
                                   &c->entropy, NULL, 0);
    if (rc != 0) {
        set_err(err_out, err_cap,
                "entropy seed failed (-0x%04x rng=0x%08x)",
                (unsigned)-rc, (unsigned)g_last_rng_rc);
        goto fail;
    }
    mbedtls_x509_crt_init(&c->cacert);
    c->cacert_inited = 1;
    char ca_diag[160];
    if (load_ca(c, ca_diag, sizeof(ca_diag)) != 0) {
        set_err(err_out, err_cap, "CA load failed (%s)", ca_diag);
        goto fail;
    }
    mbedtls_ssl_init(&c->ssl);
    c->ssl_inited = 1;
    mbedtls_ssl_config_init(&c->conf);
    c->conf_inited = 1;
    rc = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        set_err(err_out, err_cap, "TLS config failed (-0x%04x)",
                (unsigned)-rc);
        goto fail;
    }
    mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&c->conf, &c->cacert, NULL);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t)timeout_ms);
    /* We speak HTTP/1.1 (and WS upgrade over it); advertise exactly
     * that so the server never selects h2. */
    static const char *alpn[] = {"http/1.1", NULL};
    mbedtls_ssl_conf_alpn_protocols(&c->conf, alpn);
    rc = mbedtls_ssl_setup(&c->ssl, &c->conf);
    if (rc != 0) {
        set_err(err_out, err_cap, "TLS setup failed (-0x%04x)",
                (unsigned)-rc);
        goto fail;
    }
    rc = mbedtls_ssl_set_hostname(&c->ssl, host); /* SNI + verify name */
    if (rc != 0) {
        set_err(err_out, err_cap, "TLS hostname failed (-0x%04x)",
                (unsigned)-rc);
        goto fail;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, bio_recv_timeout);
    int hrc;
    while ((hrc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (hrc != MBEDTLS_ERR_SSL_WANT_READ &&
            hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            uint32_t verify = mbedtls_ssl_get_verify_result(&c->ssl);
            if (verify)
                set_err(err_out, err_cap,
                        "cert verify failed (-0x%04x verify=0x%x %s)",
                        (unsigned)-hrc, (unsigned)verify, host);
            else
                set_err(err_out, err_cap,
                        "TLS handshake failed (-0x%04x %s)",
                        (unsigned)-hrc, host);
            goto fail;
        }
    }
    uint32_t verify = mbedtls_ssl_get_verify_result(&c->ssl);
    if (verify != 0) {
        set_err(err_out, err_cap, "cert verify failed (verify=0x%x %s)",
                (unsigned)verify, host);
        goto fail;
    }
    c->ssl_ready = 1;
    return 0;
fail:
    tls_free_all(c);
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
            return sock_would_block() ? MUSE_TPORT_TIMEOUT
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
    if (c->ssl_ready) mbedtls_ssl_close_notify(&c->ssl);
    tls_free_all(c);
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
