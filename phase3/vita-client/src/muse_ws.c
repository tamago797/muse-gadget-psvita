#include "muse_ws.h"
#include "muse_http.h"
#include "muse_platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------ SHA-1 (accept check) */
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } sha1_ctx;
static uint32_t rol32(uint32_t x, int b) { return (x << b) | (x >> (32 - b)); }
static void sha1_block(sha1_ctx *c, const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i*4] << 24 | (uint32_t)p[i*4+1] << 16 |
               (uint32_t)p[i*4+2] << 8 | p[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    uint32_t a=c->h[0],b=c->h[1],d=c->h[2],e=c->h[3],f=c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t k, fn;
        if (i < 20)      { fn = (b & d) | (~b & e); k = 0x5a827999; }
        else if (i < 40) { fn = b ^ d ^ e;          k = 0x6ed9eba1; }
        else if (i < 60) { fn = (b&d)|(b&e)|(d&e);  k = 0x8f1bbcdc; }
        else             { fn = b ^ d ^ e;          k = 0xca62c1d6; }
        uint32_t tmp = rol32(a,5) + fn + f + k + w[i];
        f = e; e = d; d = rol32(b,30); b = a; a = tmp;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=d; c->h[3]+=e; c->h[4]+=f;
}
static void sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    sha1_ctx c = {{0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0},0,{0},0};
    c.len = len;
    while (len >= 64) { sha1_block(&c, data); data += 64; len -= 64; }
    uint8_t tail[128];
    memcpy(tail, data, len);
    tail[len++] = 0x80;
    size_t total = len <= 56 ? 64 : 128;
    memset(tail + len, 0, total - len);
    uint64_t bits = c.len * 8;
    for (int i = 0; i < 8; i++) tail[total-1-i] = (uint8_t)(bits >> (8*i));
    sha1_block(&c, tail);
    if (total == 128) sha1_block(&c, tail + 64);
    for (int i = 0; i < 5; i++) {
        out[i*4] = c.h[i] >> 24; out[i*4+1] = c.h[i] >> 16;
        out[i*4+2] = c.h[i] >> 8; out[i*4+3] = c.h[i];
    }
}

static const char b64chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64_encode(const uint8_t *in, size_t len, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        size_t rem = len - i;
        uint32_t v = (uint32_t)in[i] << 16 |
                     (rem > 1 ? (uint32_t)in[i+1] << 8 : 0) |
                     (rem > 2 ? in[i+2] : 0);
        out[o++] = b64chars[(v >> 18) & 63];
        out[o++] = b64chars[(v >> 12) & 63];
        out[o++] = rem > 1 ? b64chars[(v >> 6) & 63] : '=';
        out[o++] = rem > 2 ? b64chars[v & 63] : '=';
    }
    out[o] = 0;
}

/* ------------------------------------------------ ws object */
struct muse_ws {
    muse_transport *t;
    muse_transport_destroy destroy;
    void *factory_ctx;
    uint8_t rbuf[8192];
    size_t rstart, rend;
    int closed;
    int last_opcode;
    int last_close_code;
};

static int ws_fill(muse_ws *ws, int timeout_ms) {
    if (ws->rstart < ws->rend) return 1;
    int n = ws->t->read(ws->t, ws->rbuf, sizeof(ws->rbuf), timeout_ms);
    if (n == 0) return 0;
    if (n < 0) return n;
    ws->rstart = 0;
    ws->rend = (size_t)n;
    return 1;
}
static int ws_read_exact(muse_ws *ws, uint8_t *out, size_t len,
                         int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        int f = ws_fill(ws, timeout_ms);
        if (f == 0) return MUSE_WS_CLOSED;
        if (f < 0) return f;
        size_t avail = ws->rend - ws->rstart;
        size_t take = avail < len - got ? avail : len - got;
        memcpy(out + got, ws->rbuf + ws->rstart, take);
        ws->rstart += take;
        got += take;
    }
    return 0;
}
static int ws_read_line(muse_ws *ws, char *out, size_t cap, int timeout_ms) {
    size_t n = 0;
    for (;;) {
        uint8_t c;
        int rc = ws_read_exact(ws, &c, 1, timeout_ms);
        if (rc != 0) return rc;
        if (c == '\n') break;
        if (c == '\r') continue;
        if (n + 1 >= cap) return MUSE_TPORT_ERR;
        out[n++] = c;
    }
    out[n] = 0;
    return 0;
}

static int ws_send_frame(muse_ws *ws, int opcode, const uint8_t *data,
                         size_t len, int timeout_ms) {
    uint8_t mask[4];
    if (muse_rng_bytes(mask, 4) != 0) return MUSE_TPORT_ERR;
    uint8_t head[14];
    size_t hn = 0;
    head[hn++] = (uint8_t)(0x80 | opcode);
    if (len < 126) {
        head[hn++] = (uint8_t)(0x80 | len);
    } else if (len <= 0xffff) {
        head[hn++] = 0x80 | 126;
        head[hn++] = (uint8_t)(len >> 8);
        head[hn++] = (uint8_t)len;
    } else {
        head[hn++] = 0x80 | 127;
        for (int i = 7; i >= 0; i--) head[hn++] = (uint8_t)(len >> (8*i));
    }
    memcpy(head + hn, mask, 4);
    hn += 4;
    if (muse_transport_write_all(ws->t, head, hn, timeout_ms) != 0)
        return MUSE_TPORT_ERR;
    /* masked payload in chunks */
    static uint8_t chunk[4096]; /* link thread only */
    size_t sent = 0;
    while (sent < len) {
        size_t take = len - sent < sizeof(chunk) ? len - sent : sizeof(chunk);
        for (size_t i = 0; i < take; i++)
            chunk[i] = data[sent + i] ^ mask[(sent + i) & 3];
        if (muse_transport_write_all(ws->t, chunk, take, timeout_ms) != 0)
            return MUSE_TPORT_ERR;
        sent += take;
    }
    return 0;
}


/* Append sanitized printable ASCII to dst (diag strings only). */
static void diag_append(char *dst, size_t cap, const char *s) {
    size_t n = strlen(dst);
    for (; *s && n + 1 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        dst[n++] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    dst[n] = 0;
}
static void diag_redact(char *dst, const char *secret) {
    if (secret && *secret && strstr(dst, secret))
        strcpy(dst, "[redacted]");
}

muse_ws *muse_ws_connect(muse_transport_factory factory, void *factory_ctx,
                         muse_transport_destroy destroy,
                         const char *url, const char *bearer,
                         int timeout_ms, int *http_status_out,
                         char *err_out, size_t err_cap) {
    if (http_status_out) *http_status_out = 0;
    if (err_out && err_cap) err_out[0] = 0;
    int use_tls, port;
    char host[256], path[1024];
    if (muse_url_parse(url, &use_tls, host, sizeof(host), &port,
                       path, sizeof(path)) != 0) {
        if (err_out) snprintf(err_out, err_cap, "bad WSS URL");
        return NULL;
    }
    muse_transport *t = factory(factory_ctx);
    if (!t) {
        if (err_out) snprintf(err_out, err_cap, "no transport");
        return NULL;
    }
    char err[160] = "";
    if (t->connect(t, host, port, use_tls, timeout_ms, err, sizeof(err)) != 0) {
        if (err_out)
            snprintf(err_out, err_cap, "%s", err[0] ? err : "connect failed");
        t->close(t);
        if (destroy) destroy(factory_ctx, t);
        return NULL;
    }
    muse_ws *ws = calloc(1, sizeof(*ws));
    if (!ws) { t->close(t); if (destroy) destroy(factory_ctx, t); return NULL; }
    ws->last_opcode = -1;
    ws->t = t;
    ws->destroy = destroy;
    ws->factory_ctx = factory_ctx;

    uint8_t key_raw[16];
    if (muse_rng_bytes(key_raw, 16) != 0) goto fail;
    char key_b64[32];
    b64_encode(key_raw, 16, key_b64);

    char *req = malloc(8192);
    if (!req) goto fail;
    int n = snprintf(req, 8192,
        "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: musegadget/0.1.0 (PS Vita; 3.65)\r\n",
        path, host, key_b64);
    if (n >= 0 && n < 8192 && bearer) {
        int m = snprintf(req + n, 8192 - n,
                         "Authorization: Bearer %s\r\n", bearer);
        n = m < 0 ? -1 : n + m;
    }
    if (n >= 0 && n < 8192) {
        int m = snprintf(req + n, 8192 - n, "\r\n");
        n = m < 0 ? -1 : n + m;
    }
    int send_rc = (n < 0 || n >= 8192) ? -1
        : muse_transport_write_all(t, (uint8_t *)req, (size_t)n,
                                   timeout_ms);
    free(req);
    if (send_rc != 0) {
        if (err_out) snprintf(err_out, err_cap, "WSS upgrade send failed");
        goto fail;
    }

    char line[2048];
    if (ws_read_line(ws, line, sizeof(line), timeout_ms) != 0) {
        if (err_out) snprintf(err_out, err_cap, "no WSS upgrade response");
        goto fail;
    }
    int status = 0;
    if (sscanf(line, "HTTP/%*d.%*d %d", &status) != 1) {
        if (err_out) snprintf(err_out, err_cap, "bad WSS upgrade response");
        goto fail;
    }
    if (http_status_out) *http_status_out = status;
    char status_line[256] = "";
    diag_append(status_line, sizeof(status_line), line);
    char accept[128] = "";
    char diag[768] = "";
    long content_length = -1;
    for (;;) {
        if (ws_read_line(ws, line, sizeof(line), timeout_ms) != 0) goto fail;
        if (line[0] == 0) break;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = 0;
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        if (strcasecmp(line, "sec-websocket-accept") == 0)
            snprintf(accept, sizeof(accept), "%s", val);
        else if (strcasecmp(line, "content-length") == 0)
            content_length = strtol(val, NULL, 10);
        if (status != 101 &&
            (strcasecmp(line, "www-authenticate") == 0 ||
             strcasecmp(line, "retry-after") == 0 ||
             strncasecmp(line, "x-", 2) == 0)) {
            if (diag[0]) diag_append(diag, sizeof(diag), " ");
            diag_append(diag, sizeof(diag), line);
            diag_append(diag, sizeof(diag), ": ");
            diag_append(diag, sizeof(diag), val);
        }
    }
    if (status != 101) {
        /* Capture up to 200 body bytes for diagnosis (sanitized,
         * bearer-redacted). Short timeout: body is best-effort. */
        char body[201] = "";
        size_t want = content_length > 0 && content_length < 200
                          ? (size_t)content_length : 200;
        if (content_length != 0) {
            size_t got = 0;
            while (got < want) {
                uint8_t c;
                if (ws_read_exact(ws, &c, 1, 1000) != 0) break;
                body[got++] = (char)c;
                body[got] = 0;
            }
        }
        char clean[201] = "";
        diag_append(clean, sizeof(clean), body);
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "%s", status_line);
            if (diag[0]) {
                diag_append(err_out, err_cap, " | ");
                diag_append(err_out, err_cap, diag);
            }
            if (clean[0]) {
                diag_append(err_out, err_cap, " | body: ");
                diag_append(err_out, err_cap, clean);
            }
            diag_redact(err_out, bearer);
        }
        goto fail;
    }
    /* verify accept = base64(sha1(key + GUID)) */
    {
        char concat[128];
        snprintf(concat, sizeof(concat), "%s%s", key_b64,
                 "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        uint8_t digest[20];
        sha1((uint8_t *)concat, strlen(concat), digest);
        char expect[32];
        b64_encode(digest, 20, expect);
        if (strcmp(accept, expect) != 0) goto fail;
    }
    return ws;
fail:
    muse_ws_close(ws);
    return NULL;
}

int muse_ws_send_binary(muse_ws *ws, const uint8_t *data, size_t len,
                        int timeout_ms) {
    if (ws->closed) return MUSE_TPORT_ERR;
    return ws_send_frame(ws, 0x2, data, len, timeout_ms);
}

int muse_ws_recv(muse_ws *ws, uint8_t *buf, size_t cap, int *is_text,
                 int timeout_ms) {
    if (is_text) *is_text = 0;
    size_t total = 0;
    int msg_opcode = -1;
    for (;;) {
        uint8_t head[2];
        int rc = ws_read_exact(ws, head, 2, timeout_ms);
        if (rc != 0) {
            if (rc == MUSE_TPORT_TIMEOUT && total == 0) return rc;
            return rc == MUSE_WS_CLOSED ? MUSE_WS_CLOSED : MUSE_TPORT_ERR;
        }
        int fin = head[0] & 0x80;
        int rsv = head[0] & 0x70;
        int opcode = head[0] & 0x0f;
        ws->last_opcode = opcode;
        if (rsv) return MUSE_TPORT_ERR; /* no extensions negotiated */
        int masked = head[1] & 0x80;
        uint64_t len = head[1] & 0x7f;
        if (len == 126) {
            uint8_t b[2];
            if (ws_read_exact(ws, b, 2, timeout_ms) != 0)
                return MUSE_TPORT_ERR;
            len = ((uint64_t)b[0] << 8) | b[1];
        } else if (len == 127) {
            uint8_t b[8];
            if (ws_read_exact(ws, b, 8, timeout_ms) != 0)
                return MUSE_TPORT_ERR;
            len = 0;
            for (int i = 0; i < 8; i++) len = (len << 8) | b[i];
        }
        if (masked) return MUSE_TPORT_ERR; /* server must not mask */
        if (len > MUSE_WS_MAX_MESSAGE) return MUSE_TPORT_ERR;
        if (opcode >= 0x8 && (!fin || len > 125))
            return MUSE_TPORT_ERR; /* control frames: unfragmented, <=125 */

        if (opcode == 0x9) { /* ping -> pong */
            uint8_t payload[125];
            if (len > sizeof(payload)) return MUSE_TPORT_ERR;
            if (len && ws_read_exact(ws, payload, (size_t)len,
                                     timeout_ms) != 0)
                return MUSE_TPORT_ERR;
            ws_send_frame(ws, 0xA, payload, (size_t)len, timeout_ms);
            continue;
        }
        if (opcode == 0xA) { /* pong: skip */
            uint8_t payload[125];
            if (len > sizeof(payload)) return MUSE_TPORT_ERR;
            if (len && ws_read_exact(ws, payload, (size_t)len,
                                     timeout_ms) != 0)
                return MUSE_TPORT_ERR;
            continue;
        }
        if (opcode == 0x8) { /* close: consume payload, keep code */
            uint8_t payload[125];
            if (len && ws_read_exact(ws, payload, (size_t)len,
                                     timeout_ms) != 0)
                return MUSE_TPORT_ERR;
            if (len >= 2)
                ws->last_close_code = (payload[0] << 8) | payload[1];
            ws->closed = 1;
            return MUSE_WS_CLOSED;
        }
        if (opcode == 0x1 || opcode == 0x2) {
            if (msg_opcode != -1) return MUSE_TPORT_ERR;
            msg_opcode = opcode;
        } else if (opcode == 0x0) {
            if (msg_opcode == -1) return MUSE_TPORT_ERR;
        } else {
            return MUSE_TPORT_ERR;
        }
        if (total + len > cap || total + len > MUSE_WS_MAX_MESSAGE)
            return MUSE_TPORT_ERR;
        if (len && ws_read_exact(ws, buf + total, (size_t)len,
                                 timeout_ms) != 0)
            return MUSE_TPORT_ERR;
        total += (size_t)len;
        if (fin) {
            if (is_text) *is_text = (msg_opcode == 0x1);
            return (int)total;
        }
    }
}

void muse_ws_close(muse_ws *ws) {
    if (!ws) return;
    if (!ws->closed && ws->t)
        ws_send_frame(ws, 0x8, NULL, 0, 1000);
    if (ws->t) {
        ws->t->close(ws->t);
        if (ws->destroy) ws->destroy(ws->factory_ctx, ws->t);
    }
    free(ws);
}

int muse_ws_last_opcode(const muse_ws *ws) {
    return ws ? ws->last_opcode : -1;
}
int muse_ws_last_close_code(const muse_ws *ws) {
    return ws ? ws->last_close_code : 0;
}
