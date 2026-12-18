/* Minimal HTTP/1.1 client over muse_transport, for the Muse device
 * API (refresh / fetch_vms / wake). Platform-independent.
 *
 * Security rules mirrored from the official Linux client
 * (muse_api.py): requests carry tokens, so redirects are followed
 * at most 5 times and only within the same origin (scheme, host,
 * port); POST redirects only on 307/308. Any other redirect is
 * reported as its 3xx status, never followed to another host.
 */
#ifndef MUSE_HTTP_H
#define MUSE_HTTP_H

#include "muse_transport.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *key;
    const char *value;
} muse_http_header;

typedef struct {
    int status;          /* HTTP status, 0 if no response */
    char error[192];     /* transport failure detail when status==0;
                            never contains credentials */
    char *body;          /* malloc'd, NUL-terminated */
    size_t body_len;
    char location[512];  /* Location header, if any */
} muse_http_response;

void muse_http_response_free(muse_http_response *r);

/* One request to an https:// URL (http:// allowed for tests only via
 * the fake transport; the Vita TLS transport still verifies).
 * Returns 0 when an HTTP response was obtained (any status),
 * MUSE_TPORT_ERR on transport failure (status stays 0). */
int muse_http_request(muse_transport_factory factory, void *factory_ctx,
                      muse_transport_destroy destroy,
                      const char *method, const char *url,
                      const muse_http_header *headers, size_t nheaders,
                      const char *body, int timeout_ms,
                      muse_http_response *out);

/* Parse "scheme://host[:port]/path" — exposed for tests.
 * Returns 0 on success. path includes query, defaults "/". */
int muse_url_parse(const char *url, int *use_tls, char *host, size_t host_cap,
                   int *port, char *path, size_t path_cap);

#ifdef __cplusplus
}
#endif
#endif
