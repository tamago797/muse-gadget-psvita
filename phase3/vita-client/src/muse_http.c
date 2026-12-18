#include "muse_http.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *find_header(const char *buf, const char *name) {
    size_t nlen = strlen(name);
    for (const char *p = buf; *p; p++) {
        if ((p == buf || p[-1] == '\n') &&
            strncasecmp(p, name, nlen) == 0)
            return p;
    }
    return NULL;
}

#define MAX_RESPONSE (1024 * 1024)
#define MAX_REDIRECTS 5

int muse_url_parse(const char *url, int *use_tls, char *host, size_t host_cap,
                   int *port, char *path, size_t path_cap) {
    const char *p;
    if (strncmp(url, "https://", 8) == 0) { *use_tls = 1; *port = 443; p = url + 8; }
    else if (strncmp(url, "wss://", 6) == 0) { *use_tls = 1; *port = 443; p = url + 6; }
    else if (strncmp(url, "http://", 7) == 0) { *use_tls = 0; *port = 80; p = url + 7; }
    else if (strncmp(url, "ws://", 5) == 0) { *use_tls = 0; *port = 80; p = url + 5; }
    else return -1;
    if (strchr(p, '@')) return -1; /* no userinfo */
    const char *slash = strchr(p, '/');
    const char *authority_end = slash ? slash : p + strlen(p);
    const char *colon = NULL;
    if (*p == '[') { /* IPv6 literal */
        const char *close = strchr(p, ']');
        if (!close || close > authority_end) return -1;
        if (close + 1 < authority_end) {
            if (close[1] != ':') return -1;
            colon = close + 1;
        }
        size_t hn = (size_t)(close - p - 1);
        if (hn == 0 || hn >= host_cap) return -1;
        memcpy(host, p + 1, hn);
        host[hn] = 0;
    } else {
        for (const char *q = p; q < authority_end; q++)
            if (*q == ':') colon = q;
        const char *hend = colon ? colon : authority_end;
        size_t hn = (size_t)(hend - p);
        if (hn == 0 || hn >= host_cap) return -1;
        memcpy(host, p, hn);
        host[hn] = 0;
        for (size_t i = 0; i < hn; i++) host[i] = tolower((uint8_t)host[i]);
    }
    if (colon) {
        char *end = NULL;
        long v = strtol(colon + 1, &end, 10);
        if (end != authority_end || v <= 0 || v > 65535) return -1;
        *port = (int)v;
    }
    const char *pp = slash ? slash : "/";
    if (strlen(pp) >= path_cap) return -1;
    strcpy(path, pp);
    return 0;
}

void muse_http_response_free(muse_http_response *r) {
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
}

/* Buffered reader over a transport. */
typedef struct {
    muse_transport *t;
    uint8_t buf[8192];
    size_t start, end;
    int eof;
} reader;

static int reader_fill(reader *r, int timeout_ms) {
    if (r->start < r->end) return 1;
    if (r->eof) return 0;
    int n = r->t->read(r->t, r->buf, sizeof(r->buf), timeout_ms);
    if (n == 0) { r->eof = 1; return 0; }
    if (n < 0) return -1;
    r->start = 0;
    r->end = (size_t)n;
    return 1;
}

/* Read one CRLF/LF line (without terminator). Returns length or -1. */
static int reader_line(reader *r, char *out, size_t cap, int timeout_ms) {
    size_t n = 0;
    for (;;) {
        int f = reader_fill(r, timeout_ms);
        if (f < 0) return -1;
        if (f == 0) break;
        uint8_t c = r->buf[r->start++];
        if (c == '\n') break;
        if (c == '\r') continue;
        if (n + 1 < cap) out[n++] = c;
        else return -1;
    }
    out[n] = 0;
    return (int)n;
}

static int reader_exact(reader *r, uint8_t *out, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        int f = reader_fill(r, timeout_ms);
        if (f <= 0) return -1;
        size_t avail = r->end - r->start;
        size_t take = avail < len - got ? avail : len - got;
        memcpy(out + got, r->buf + r->start, take);
        r->start += take;
        got += take;
    }
    return 0;
}

static int do_request_once(muse_transport_factory factory, void *fctx,
                           muse_transport_destroy destroy,
                           const char *method, const char *url,
                           const muse_http_header *headers, size_t nheaders,
                           const char *body, int timeout_ms,
                           muse_http_response *out) {
    int use_tls, port;
    char host[256], path[1024];
    if (muse_url_parse(url, &use_tls, host, sizeof(host), &port,
                       path, sizeof(path)) != 0) {
        snprintf(out->error, sizeof(out->error), "bad URL");
        return MUSE_TPORT_ERR;
    }
    muse_transport *t = factory(fctx);
    if (!t) {
        snprintf(out->error, sizeof(out->error), "no transport");
        return MUSE_TPORT_ERR;
    }
    int rc = MUSE_TPORT_ERR;
    char err[160] = "";
    if (t->connect(t, host, port, use_tls, timeout_ms, err, sizeof(err)) != 0) {
        snprintf(out->error, sizeof(out->error), "%s",
                 err[0] ? err : "connect failed");
        goto done;
    }

    {
        /* Build request head. */
        size_t cap = 4096 + (body ? strlen(body) : 0);
        for (size_t i = 0; i < nheaders; i++)
            cap += strlen(headers[i].key) + strlen(headers[i].value) + 4;
        char *req = malloc(cap);
        if (!req) goto done;
        int n = snprintf(req, cap,
                         "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n",
                         method, path, host);
        for (size_t i = 0; i < nheaders && n >= 0 && (size_t)n < cap; i++) {
            int m = snprintf(req + n, cap - n, "%s: %s\r\n",
                             headers[i].key, headers[i].value);
            n = m < 0 ? -1 : n + m;
        }
        if (body && n >= 0 && (size_t)n < cap) {
            int m = snprintf(req + n, cap - n, "Content-Length: %lu\r\n",
                             (unsigned long)strlen(body));
            n = m < 0 ? -1 : n + m;
        }
        if (n >= 0 && (size_t)n < cap) {
            int m = snprintf(req + n, cap - n, "\r\n");
            n = m < 0 ? -1 : n + m;
        }
        if (body && n >= 0 && (size_t)n + strlen(body) <= cap) {
            size_t bl = strlen(body);
            memcpy(req + n, body, bl);
            n += (int)bl;
        } else if (body) {
            n = -1;
        }
        int wrc = (n < 0 || (size_t)n > cap) ? -1
            : muse_transport_write_all(t, (uint8_t *)req, (size_t)n,
                                       timeout_ms);
        free(req);
        if (wrc != 0) {
            snprintf(out->error, sizeof(out->error),
                     "send failed (%s)", host);
            goto done;
        }
    }

    {
        static reader r; /* link thread only; keeps 8KB off stack */
        memset(&r, 0, sizeof(r));
        r.t = t;
        char line[2048];
        if (reader_line(&r, line, sizeof(line), timeout_ms) < 0) {
            snprintf(out->error, sizeof(out->error),
                     "no HTTP response (%s)", host);
            goto done;
        }
        int status = 0;
        if (sscanf(line, "HTTP/%*d.%*d %d", &status) != 1) {
            snprintf(out->error, sizeof(out->error),
                     "bad HTTP response (%s)", host);
            goto done;
        }
        out->status = status;
        long content_length = -1;
        int chunked = 0;
        for (;;) {
            if (reader_line(&r, line, sizeof(line), timeout_ms) < 0) {
                snprintf(out->error, sizeof(out->error),
                         "response headers failed (%s)", host);
                goto done;
            }
            if (line[0] == 0) break;
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = 0;
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            if (strcasecmp(line, "content-length") == 0)
                content_length = strtol(val, NULL, 10);
            else if (strcasecmp(line, "transfer-encoding") == 0 &&
                     find_header(val, "chunked"))
                chunked = 1;
            else if (strcasecmp(line, "location") == 0)
                snprintf(out->location, sizeof(out->location), "%s", val);
        }
        /* Body */
        size_t cap = 16384, len = 0;
        char *buf = malloc(cap);
        if (!buf) goto done;
        int ok = 1;
        if (chunked) {
            for (;;) {
                if (reader_line(&r, line, sizeof(line), timeout_ms) < 0) {
                    ok = 0; break;
                }
                long chunk = strtol(line, NULL, 16);
                if (chunk < 0 || len + (size_t)chunk > MAX_RESPONSE) {
                    ok = 0; break;
                }
                if (chunk == 0) {
                    /* trailers until empty line */
                    while (reader_line(&r, line, sizeof(line),
                                       timeout_ms) > 0) {}
                    break;
                }
                if (len + (size_t)chunk + 1 > cap) {
                    while (len + (size_t)chunk + 1 > cap) cap *= 2;
                    char *nb = realloc(buf, cap);
                    if (!nb) { ok = 0; break; }
                    buf = nb;
                }
                if (reader_exact(&r, (uint8_t *)buf + len, (size_t)chunk,
                                 timeout_ms) != 0) { ok = 0; break; }
                len += (size_t)chunk;
                char crlf[8];
                if (reader_line(&r, crlf, sizeof(crlf), timeout_ms) < 0) {
                    ok = 0; break;
                }
            }
        } else if (content_length >= 0) {
            if (content_length > MAX_RESPONSE) ok = 0;
            else {
                if ((size_t)content_length + 1 > cap) {
                    cap = (size_t)content_length + 1;
                    char *nb = realloc(buf, cap);
                    if (!nb) ok = 0; else buf = nb;
                }
                if (ok && content_length > 0 &&
                    reader_exact(&r, (uint8_t *)buf, (size_t)content_length,
                                 timeout_ms) != 0)
                    ok = 0;
                len = (size_t)content_length;
            }
        } else {
            /* read to EOF */
            for (;;) {
                int f = reader_fill(&r, timeout_ms);
                if (f < 0) { ok = 0; break; }
                if (f == 0) break;
                size_t avail = r.end - r.start;
                if (len + avail > MAX_RESPONSE) { ok = 0; break; }
                if (len + avail + 1 > cap) {
                    while (len + avail + 1 > cap) cap *= 2;
                    char *nb = realloc(buf, cap);
                    if (!nb) { ok = 0; break; }
                    buf = nb;
                }
                memcpy(buf + len, r.buf + r.start, avail);
                len += avail;
                r.start = r.end;
            }
        }
        if (!ok) {
            free(buf);
            if (!out->error[0])
                snprintf(out->error, sizeof(out->error),
                         "response body failed (%s)", host);
            goto done;
        }
        buf[len] = 0;
        out->body = buf;
        out->body_len = len;
        rc = 0;
    }
done:
    t->close(t);
    if (destroy) destroy(fctx, t);
    return rc;
}

static int same_origin(const char *a, const char *b) {
    int ta, tb, pa, pb;
    char ha[256], hb[256], xa[64], xb[64];
    if (muse_url_parse(a, &ta, ha, sizeof(ha), &pa, xa, sizeof(xa)) != 0)
        return 0;
    if (muse_url_parse(b, &tb, hb, sizeof(hb), &pb, xb, sizeof(xb)) != 0)
        return 0;
    return ta == tb && pa == pb && strcmp(ha, hb) == 0;
}

int muse_http_request(muse_transport_factory factory, void *factory_ctx,
                      muse_transport_destroy destroy,
                      const char *method, const char *url,
                      const muse_http_header *headers, size_t nheaders,
                      const char *body, int timeout_ms,
                      muse_http_response *out) {
    memset(out, 0, sizeof(*out));
    char current[1200];
    snprintf(current, sizeof(current), "%s", url);
    for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
        muse_http_response_free(out);
        memset(out, 0, sizeof(*out));
        int rc = do_request_once(factory, factory_ctx, destroy, method,
                                 current, headers, nheaders, body,
                                 timeout_ms, out);
        if (rc != 0) return rc;
        int st = out->status;
        if (st < 300 || st >= 400 || !out->location[0]) return 0;
        /* Redirect: only within origin; POST only 307/308. */
        if (strcmp(method, "GET") != 0 && st != 307 && st != 308)
            return 0;
        char target[1200];
        if (strstr(out->location, "://")) {
            snprintf(target, sizeof(target), "%s", out->location);
        } else if (out->location[0] == '/') {
            /* origin + absolute path */
            int use_tls, port;
            char host[256], path[64];
            if (muse_url_parse(current, &use_tls, host, sizeof(host), &port,
                               path, sizeof(path)) != 0)
                return 0;
            snprintf(target, sizeof(target), "%s://%s:%d%s",
                     use_tls ? "https" : "http", host, port, out->location);
        } else {
            return 0; /* relative redirect: not followed */
        }
        if (!same_origin(current, target)) return 0;
        snprintf(current, sizeof(current), "%s", target);
    }
    return 0; /* too many redirects: report last 3xx */
}
