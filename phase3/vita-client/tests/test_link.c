/* Host tests for milestone 2: store, HTTP, WS, API, link state
 * machine against a scripted fake transport (no real network, no
 * real credentials). The fake server does a real Noise XX responder
 * handshake and answers link.register.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "muse_api.h"
#include "muse_http.h"
#include "muse_link.h"
#include "muse_platform.h"
#include "muse_proto.h"
#include "muse_store.h"
#include "muse_ws.h"

static int passed = 0, failed = 0;
#define CHECK(name, cond) do { \
    if (cond) { passed++; printf("PASS %s\n", name); } \
    else { failed++; printf("FAIL %s\n", name); } \
} while (0)

/* deterministic RNG */
static uint8_t rng_counter = 1;
static int test_rng(void *ctx, uint8_t *out, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) out[i] = rng_counter++;
    return 0;
}
static uint64_t fake_now_ms_val = 1000000;
static int64_t fake_now_unix_val = 1800000000;
static uint64_t fake_now_ms(void *ctx) { (void)ctx; return fake_now_ms_val; }
static int64_t fake_now_unix(void *ctx) { (void)ctx; return fake_now_unix_val; }

/* ------------------------------------------------ fake transport */
#define FAKE_QUEUE_CAP (256 * 1024)
typedef struct fake_conn {
    uint8_t read_queue[FAKE_QUEUE_CAP];
    size_t read_len, read_pos;
    char request[8192];       /* captured HTTP/WS-upgrade request */
    size_t request_len;
    int is_ws;
    int ws_stage;             /* 0 upgrade, 1 msg1, 2 msg3, 3 session */
    muse_noise_xx noise;
    muse_cipher_state send_cipher, recv_cipher;
    int64_t control_stream_id;
    int64_t chat_sub_stream_id;
    char chat_body[8192];
    char tts_path[256];
    int tts_requests;
    char register_json[4096];
    char last_control_json[4096];
    struct fake_server *server;
} fake_conn;

typedef struct fake_server {
    /* scripted HTTP responses, consumed in order */
    const char *http_responses[16];
    int http_count, http_index;
    char http_requests[16][4096];
    int ws_upgrade_status;    /* 101 default */
    const char *ws_upgrade_response; /* full scripted non-101 response */
    int ws_connections;
    fake_conn *current_ws;
    int ping_before_msg2;
    int fragment_msg2;
    int msg2_payload;
    int send_unpaired_after_register;
    int send_invoke_after_register;
    const char *connect_error; /* if set, connect() fails with this */
} fake_server;

static void queue_bytes(fake_conn *c, const uint8_t *data, size_t len) {
    memcpy(c->read_queue + c->read_len, data, len);
    c->read_len += len;
}
static void queue_str(fake_conn *c, const char *s) {
    queue_bytes(c, (const uint8_t *)s, strlen(s));
}

/* server WS frame (unmasked) */
static void queue_ws_frame_fin(fake_conn *c, int fin, int opcode,
                               const uint8_t *data, size_t len) {
    uint8_t head[10];
    size_t hn = 0;
    head[hn++] = (fin ? 0x80 : 0) | opcode;
    if (len < 126) head[hn++] = (uint8_t)len;
    else if (len <= 0xffff) {
        head[hn++] = 126; head[hn++] = len >> 8; head[hn++] = len;
    } else {
        head[hn++] = 127;
        for (int i = 7; i >= 0; i--) head[hn++] = (uint8_t)(len >> (8*i));
    }
    queue_bytes(c, head, hn);
    queue_bytes(c, data, len);
}
static void queue_ws_frame(fake_conn *c, int opcode, const uint8_t *data,
                           size_t len) {
    queue_ws_frame_fin(c, 1, opcode, data, len);
}

/* encrypt + frame a service payload to the client */
static void server_send_service(fake_conn *c, const uint8_t *payload,
                                size_t len) {
    uint8_t frame[8192], wire[8192];
    int fl = muse_encode_noise_frame(777, 0, 1, payload, len,
                                     frame, sizeof(frame));
    size_t wl = muse_cipher_encrypt(&c->send_cipher, NULL, 0, frame,
                                    (size_t)fl, wire);
    queue_ws_frame(c, 0x2, wire, wl);
}

static void server_send_control(fake_conn *c, const char *json) {
    uint8_t msg[4096], sframe[8192], resp[8192];
    int ml = muse_encode_control_message(json, msg, sizeof(msg));
    int fl = muse_encode_service_frame_body_chunk(
        c->control_stream_id, msg, (size_t)ml, 0, sframe, sizeof(sframe));
    /* ServiceResponse {1: payload} */
    int rl = 0;
    resp[rl++] = 0x0a;
    /* varint length */
    size_t v = (size_t)fl;
    while (v >= 0x80) { resp[rl++] = (v & 0x7f) | 0x80; v >>= 7; }
    resp[rl++] = (uint8_t)v;
    memcpy(resp + rl, sframe, (size_t)fl);
    rl += fl;
    server_send_service(c, resp, (size_t)rl);
}

static void server_send_frame(fake_conn *c, const uint8_t *sframe, int fl) {
    uint8_t resp[8192];
    int rl = 0;
    resp[rl++] = 0x0a;
    size_t v = (size_t)fl;
    while (v >= 0x80) { resp[rl++] = (v & 0x7f) | 0x80; v >>= 7; }
    resp[rl++] = (uint8_t)v;
    memcpy(resp + rl, sframe, (size_t)fl);
    rl += fl;
    server_send_service(c, resp, (size_t)rl);
}
static void server_send_response(fake_conn *c, int64_t sid, int status,
                                 const char *body) {
    /* ApplicationResponse {1: status varint, 3: body bytes} */
    uint8_t inner[4096]; int il = 0;
    inner[il++] = (1 << 3) | 0;
    inner[il++] = (uint8_t)(status & 0x7f);
    if (status >= 0x80) inner[il-1] |= 0x80, inner[il++] = status >> 7;
    size_t bl = body ? strlen(body) : 0;
    if (bl) {
        inner[il++] = (3 << 3) | 2;
        size_t v = bl;
        while (v >= 0x80) { inner[il++] = (v & 0x7f) | 0x80; v >>= 7; }
        inner[il++] = (uint8_t)v;
        memcpy(inner + il, body, bl); il += (int)bl;
    }
    /* ServiceFrame {1: stream_id, 3: response} */
    uint8_t sframe[8192]; int fl = 0;
    sframe[fl++] = (1 << 3) | 0; sframe[fl++] = (uint8_t)sid;
    sframe[fl++] = (3 << 3) | 2;
    size_t v = (size_t)il;
    while (v >= 0x80) { sframe[fl++] = (v & 0x7f) | 0x80; v >>= 7; }
    sframe[fl++] = (uint8_t)v;
    memcpy(sframe + fl, inner, (size_t)il); fl += il;
    server_send_frame(c, sframe, fl);
}
static void server_send_chunk(fake_conn *c, int64_t sid,
                              const char *data, size_t len) {
    uint8_t sframe[8192];
    int fl = muse_encode_service_frame_body_chunk(
        sid, (const uint8_t *)data, len, 0, sframe, sizeof(sframe));
    if (fl > 0) server_send_frame(c, sframe, fl);
}

/* handle one decrypted client service request */
static void server_handle_service(fake_conn *c, const uint8_t *data,
                                  size_t len) {
    /* ServiceRequest {1: service, 2: payload=ServiceFrame} */
    const uint8_t *frame;
    size_t frame_len;
    if (muse_proto_get_bytes(data, len, 2, &frame, &frame_len) != 1) return;
    int64_t stream_id;
    muse_frame_kind kind;
    const uint8_t *inner;
    size_t inner_len;
    if (muse_decode_service_frame(frame, frame_len, &stream_id, &kind,
                                  &inner, &inner_len) != 0)
        return;
    if (kind == MUSE_FRAME_REQUEST) {
        const uint8_t *path; size_t path_len;
        char pathbuf[128] = "";
        if (muse_proto_get_bytes(inner, inner_len, 2, &path, &path_len) == 1)
            snprintf(pathbuf, sizeof(pathbuf), "%.*s", (int)path_len, path);
        if (strcmp(pathbuf, "/chat/subscribe") == 0) {
            c->chat_sub_stream_id = stream_id;
            server_send_response(c, stream_id, 200, "");
            return;
        }
        if (strcmp(pathbuf, "/chat/stream") == 0) {
            const uint8_t *body; size_t body_len;
            if (muse_proto_get_bytes(inner, inner_len, 4, &body,
                                     &body_len) == 1)
                snprintf(c->chat_body, sizeof(c->chat_body), "%.*s",
                         (int)body_len, body);
            /* Realistic shape (official muse_turn): ack carries
             * BOTH message_id and reply_to_message_id (different),
             * replies name reply_to_message_id as parent, a
             * message.user row and a terminal task.status arrive
             * BEFORE the delta text. Events before ack exercise
             * pending replay; NDJSON split mid-line. */
            const char *ev0 =
                "{\"type\":\"event\",\"event\":\"message.user\","
                "\"payload\":{\"message_id\":\"u1-reply\","
                "\"role\":\"user\"}}\n"
                "{\"type\":\"event\",\"event\":\"task.status\","
                "\"payload\":{\"status\":\"completed\","
                "\"reply_to_message_id\":\"u1-reply\"}}\n";
            const char *ev1 =
                "{\"type\":\"event\",\"event\":\"delta.text_append\","
                "\"payload\":{\"message_id\":\"a1\","
                "\"reply_to_message_id\":\"u1-reply\",\"text\":\"你好\"}}\n";
            const char *ev2 =
                "{\"type\":\"event\",\"event\":\"delta.text_append\","
                "\"payload\":{\"message_id\":\"a1\","
                "\"reply_to_message_id\":\"u1-reply\",\"text\":\"，世界\"}}\n"
                "{\"type\":\"event\",\"event\":\"delta.message_done\","
                "\"payload\":{\"message_id\":\"a1\","
                "\"reply_to_message_id\":\"u1-reply\","
                "\"display_text\":\"你好，世界\"}}\n";
            server_send_chunk(c, c->chat_sub_stream_id, ev0, strlen(ev0));
            server_send_chunk(c, c->chat_sub_stream_id, ev1, 20);
            server_send_chunk(c, c->chat_sub_stream_id, ev1 + 20,
                              strlen(ev1) - 20);
            server_send_chunk(c, c->chat_sub_stream_id, ev2, strlen(ev2));
            server_send_response(c, stream_id, 200,
                "{\"ok\":true,\"result\":{\"message_id\":\"u1-msg\","
                "\"reply_to_message_id\":\"u1-reply\"}}");
            return;
        }
        if (strstr(pathbuf, "tts-stream")) {
            snprintf(c->tts_path, sizeof(c->tts_path), "%s", pathbuf);
            c->tts_requests++;
            if (strstr(pathbuf, "/api/voice/tts-stream")) {
                server_send_response(c, stream_id, 404, "");
                return;
            }
            server_send_response(c, stream_id, 200, "ID3fake");
            uint8_t sframe[256];
            int fl = muse_encode_service_frame_body_chunk(
                stream_id, (const uint8_t *)"mp3data", 7, 1,
                sframe, sizeof(sframe));
            if (fl > 0) server_send_frame(c, sframe, fl);
            return;
        }
        c->control_stream_id = stream_id;
        return;
    }
    if (kind != MUSE_FRAME_BODY_CHUNK) return;
    const uint8_t *body;
    size_t body_len;
    if (muse_proto_get_bytes(inner, inner_len, 1, &body, &body_len) != 1)
        return;
    const uint8_t *json;
    size_t json_len;
    int consumed = muse_decode_control_message(body, body_len, &json,
                                               &json_len);
    if (consumed <= 0 || json_len == 0) return;
    snprintf(c->last_control_json, sizeof(c->last_control_json),
             "%.*s", (int)json_len, json);
    if (strstr(c->last_control_json, "link.register")) {
        snprintf(c->register_json, sizeof(c->register_json), "%s",
                 c->last_control_json);
        /* extract id */
        char id[128] = "";
        const char *p = strstr(c->last_control_json, "\"id\":\"");
        if (p) sscanf(p + 6, "%127[^\"]", id);
        char reply[512];
        snprintf(reply, sizeof(reply),
                 "{\"id\":\"%s\",\"ok\":true,\"result\":{}}", id);
        server_send_control(c, reply);
        if (c->server->send_invoke_after_register)
            server_send_control(c,
                "{\"method\":\"link.invoke\",\"id\":\"inv-1\","
                "\"command\":\"device.status\",\"params\":{}}");
        if (c->server->send_unpaired_after_register)
            server_send_control(c, "{\"event\":\"link.unpaired\"}");
    }
}

/* decode one client WS frame from buf; returns bytes consumed or 0 */
static int fake_ws_frame(fake_conn *c, const uint8_t *buf, size_t len) {
    if (len < 2) return 0;
    int opcode = buf[0] & 0x0f;
    int masked = buf[1] & 0x80;
    uint64_t plen = buf[1] & 0x7f;
    size_t off = 2;
    if (plen == 126) {
        if (len < off + 2) return 0;
        plen = (buf[off] << 8) | buf[off+1];
        off += 2;
    } else if (plen == 127) {
        if (len < off + 8) return 0;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | buf[off+i];
        off += 8;
    }
    uint8_t mask[4] = {0,0,0,0};
    if (masked) {
        if (len < off + 4) return 0;
        memcpy(mask, buf + off, 4);
        off += 4;
    }
    if (len < off + plen) return 0;
    uint8_t payload[8192];
    if (plen > sizeof(payload)) return -1;
    for (uint64_t i = 0; i < plen; i++)
        payload[i] = buf[off+i] ^ mask[i & 3];

    if (opcode == 0x9) { /* ping -> pong */
        queue_ws_frame(c, 0xA, payload, (size_t)plen);
    } else if (opcode == 0x2) {
        if (c->ws_stage == 1) { /* Noise msg1 */
            uint8_t s[32], e[32], msg[128];
            memset(s, 0x51, 32); memset(e, 0x52, 32);
            muse_noise_responder_init(&c->noise, s, e);
            muse_noise_read_msg1(&c->noise, payload, (size_t)plen, NULL);
            if (c->server->ping_before_msg2)
                queue_ws_frame(c, 0x9, (const uint8_t *)"hb", 2);
            int n = c->server->msg2_payload
                ? muse_noise_write_msg2(&c->noise,
                                        (const uint8_t *)"hello", 5, msg)
                : muse_noise_write_msg2(&c->noise, NULL, 0, msg);
            if (c->server->fragment_msg2 && n > 10) {
                queue_ws_frame_fin(c, 0, 0x2, msg, 10);
                queue_ws_frame_fin(c, 1, 0x0, msg + 10, (size_t)n - 10);
            } else {
                queue_ws_frame(c, 0x2, msg, (size_t)n);
            }
            c->ws_stage = 2;
        } else if (c->ws_stage == 2) { /* Noise msg3 */
            muse_noise_read_msg3(&c->noise, payload, (size_t)plen, NULL);
            muse_noise_split(&c->noise, &c->send_cipher, &c->recv_cipher);
            c->ws_stage = 3;
        } else if (c->ws_stage == 3) {
            uint8_t plain[8192];
            int pl = muse_cipher_decrypt(&c->recv_cipher, NULL, 0,
                                         payload, (size_t)plen, plain);
            if (pl > 0) {
                int64_t cid; uint32_t idx, total;
                const uint8_t *p; size_t pl2;
                if (muse_decode_noise_frame(plain, (size_t)pl, &cid, &idx,
                                            &total, &p, &pl2) == 0)
                    server_handle_service(c, p, pl2);
            }
        }
    }
    return (int)(off + plen);
}

static int fake_connect(muse_transport *t, const char *host, int port,
                        int use_tls, int timeout_ms, char *err,
                        size_t err_cap) {
    (void)host; (void)port; (void)use_tls; (void)timeout_ms;
    fake_conn *c = t->ctx;
    if (c->server->connect_error) {
        if (err) snprintf(err, err_cap, "%s", c->server->connect_error);
        return -1;
    }
    c->read_len = c->read_pos = 0;
    c->request_len = 0;
    c->is_ws = 0;
    c->ws_stage = 0;
    return 0;
}

static int fake_write(muse_transport *t, const uint8_t *buf, size_t len,
                      int timeout_ms) {
    (void)timeout_ms;
    fake_conn *c = t->ctx;
    fake_server *srv = c->server;
    if (!c->is_ws) {
        /* accumulate until end of HTTP head (and body by length) */
        size_t take = len;
        if (c->request_len + take >= sizeof(c->request))
            take = sizeof(c->request) - 1 - c->request_len;
        memcpy(c->request + c->request_len, buf, take);
        c->request_len += take;
        c->request[c->request_len] = 0;
        char *head_end = strstr(c->request, "\r\n\r\n");
        if (!head_end) return (int)len;
        /* body complete? */
        const char *cl = strstr(c->request, "Content-Length:");
        long want = cl ? strtol(cl + 15, NULL, 10) : 0;
        size_t have_body = c->request_len - (size_t)(head_end + 4 - c->request);
        if ((long)have_body < want) return (int)len;

        if (strstr(c->request, "Upgrade: websocket")) {
            c->is_ws = 1;
            srv->ws_connections++;
            srv->current_ws = c;
            int status = srv->ws_upgrade_status ? srv->ws_upgrade_status : 101;
            if (status != 101 && srv->ws_upgrade_response) {
                queue_str(c, srv->ws_upgrade_response);
                return (int)len;
            }
            if (status != 101) {
                char resp[256];
                snprintf(resp, sizeof(resp),
                         "HTTP/1.1 %d Error\r\nContent-Length: 0\r\n\r\n",
                         status);
                queue_str(c, resp);
                return (int)len;
            }
            /* compute accept from client key: reuse known test vector
             * path — extract key and compute with our own sha1? The
             * client verifies; fake must produce correct accept.
             * We cheat: the test RNG is deterministic but key bytes
             * vary; implement accept via muse_ws internals is not
             * exposed, so use a tiny local SHA1 copy through the
             * token-proof-free route: call the same algorithm via
             * a duplicated minimal implementation below. */
            extern void fake_ws_accept(const char *key, char *out);
            char key[128] = "";
            const char *kp = strstr(c->request, "Sec-WebSocket-Key:");
            if (kp) sscanf(kp + 18, " %127s", key);
            char accept[64];
            fake_ws_accept(key, accept);
            char resp[512];
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
            queue_str(c, resp);
            c->ws_stage = 1;
            return (int)len;
        }
        /* plain HTTP: record + scripted response */
        if (srv->http_index < 16)
            snprintf(srv->http_requests[srv->http_index], 4096, "%.4000s",
                     c->request);
        const char *resp = srv->http_index < srv->http_count
                               ? srv->http_responses[srv->http_index]
                               : "HTTP/1.1 500 Err\r\nContent-Length: 0\r\n\r\n";
        srv->http_index++;
        queue_str(c, resp);
        return (int)len;
    }
    /* WS frames, possibly several / partial: buffer them */
    static uint8_t pending[16384];
    static size_t pending_len = 0;
    /* NOTE: single fake connection at a time in tests */
    memcpy(pending + pending_len, buf, len);
    pending_len += len;
    size_t off = 0;
    while (off < pending_len) {
        int used = fake_ws_frame(c, pending + off, pending_len - off);
        if (used <= 0) break;
        off += (size_t)used;
    }
    memmove(pending, pending + off, pending_len - off);
    pending_len -= off;
    return (int)len;
}

static int fake_read(muse_transport *t, uint8_t *buf, size_t cap,
                     int timeout_ms) {
    (void)timeout_ms;
    fake_conn *c = t->ctx;
    if (c->read_pos >= c->read_len) return MUSE_TPORT_TIMEOUT;
    size_t avail = c->read_len - c->read_pos;
    size_t take = avail < cap ? avail : cap;
    memcpy(buf, c->read_queue + c->read_pos, take);
    c->read_pos += take;
    if (c->read_pos == c->read_len) c->read_len = c->read_pos = 0;
    return (int)take;
}
static void fake_close(muse_transport *t) { (void)t; }

static muse_transport *fake_factory(void *ctx) {
    fake_server *srv = ctx;
    muse_transport *t = calloc(1, sizeof(*t));
    fake_conn *c = calloc(1, sizeof(*c));
    c->server = srv;
    t->ctx = c;
    t->connect = fake_connect;
    t->read = fake_read;
    t->write = fake_write;
    t->close = fake_close;
    return t;
}
static void fake_destroy(void *ctx, muse_transport *t) {
    (void)ctx;
    free(t->ctx);
    free(t);
}

/* minimal SHA1+base64 for Sec-WebSocket-Accept (test-only copy) */
static const char b64t[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
void fake_ws_accept(const char *key, char *out) {
    /* Use the RFC 6455 example transformation via a compact SHA1. */
    char concat[256];
    snprintf(concat, sizeof(concat), "%s%s", key,
             "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    /* SHA1 */
    uint32_t h[5] = {0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0};
    size_t len = strlen(concat);
    uint8_t msg[512];
    memcpy(msg, concat, len);
    msg[len++] = 0x80;
    size_t total = len <= 56 ? 64 : 128;
    memset(msg + len, 0, total - len);
    uint64_t bits = (uint64_t)strlen(concat) * 8;
    for (int i = 0; i < 8; i++) msg[total-1-i] = bits >> (8*i);
    for (size_t blk = 0; blk < total; blk += 64) {
        uint32_t w[80];
        const uint8_t *p = msg + blk;
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)p[i*4]<<24|(uint32_t)p[i*4+1]<<16|
                   (uint32_t)p[i*4+2]<<8|p[i*4+3];
        for (int i = 16; i < 80; i++) {
            uint32_t x = w[i-3]^w[i-8]^w[i-14]^w[i-16];
            w[i] = (x << 1) | (x >> 31);
        }
        uint32_t a=h[0],b=h[1],d=h[2],e=h[3],f=h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t k, fn;
            if (i<20){fn=(b&d)|(~b&e);k=0x5a827999;}
            else if (i<40){fn=b^d^e;k=0x6ed9eba1;}
            else if (i<60){fn=(b&d)|(b&e)|(d&e);k=0x8f1bbcdc;}
            else {fn=b^d^e;k=0xca62c1d6;}
            uint32_t tmp = ((a<<5)|(a>>27)) + fn + f + k + w[i];
            f=e;e=d;d=(b<<30)|(b>>2);b=a;a=tmp;
        }
        h[0]+=a;h[1]+=b;h[2]+=d;h[3]+=e;h[4]+=f;
    }
    uint8_t digest[20];
    for (int i = 0; i < 5; i++) {
        digest[i*4]=h[i]>>24; digest[i*4+1]=h[i]>>16;
        digest[i*4+2]=h[i]>>8; digest[i*4+3]=h[i];
    }
    size_t o = 0;
    for (size_t i = 0; i < 20; i += 3) {
        size_t rem = 20 - i;
        uint32_t v = (uint32_t)digest[i]<<16 |
                     (rem>1?(uint32_t)digest[i+1]<<8:0) |
                     (rem>2?digest[i+2]:0);
        out[o++] = b64t[(v>>18)&63];
        out[o++] = b64t[(v>>12)&63];
        out[o++] = rem>1?b64t[(v>>6)&63]:'=';
        out[o++] = rem>2?b64t[v&63]:'=';
    }
    out[o] = 0;
}

/* ------------------------------------------------ helpers */
static char state_dir[256];
static void write_state_file(const char *name, const char *content) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", state_dir, name);
    FILE *f = fopen(path, "w");
    fputs(content, f);
    fclose(f);
}
static void make_state_dir(void) {
    snprintf(state_dir, sizeof(state_dir), "/tmp/muse_link_test_%d",
             (int)getpid());
    mkdir(state_dir, 0700);
}

static const char *PAIRING_JSON =
    "{\"access_token\":\"mga_old_access\",\"refresh_token\":"
    "\"hatch_refresh:mgr_old_refresh\",\"node_id\":\"gadget-1a2b3c\","
    "\"username\":\"tester\",\"api_url_v2\":\"https://api.muse.ai\","
    "\"noise_host\":\"hatch.metaaivm.com\",\"preferred_vm_id\":\"vm-b\","
    "\"access_token_saved_at\":1700000000}";

static muse_link *make_link(fake_server *srv) {
    muse_link_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.state_dir = state_dir;
    cfg.factory = fake_factory;
    cfg.factory_ctx = srv;
    cfg.destroy = fake_destroy;
    cfg.display_name = "PS Vita";
    cfg.version = "0.2.0";
    cfg.timeout_ms = 3000;
    cfg.now_ms = fake_now_ms;
    cfg.now_unix = fake_now_unix;
    return muse_link_create(&cfg);
}

/* drive steps until state reached or budget exhausted */
static muse_link_state drive(muse_link *l, muse_link_state want, int max) {
    for (int i = 0; i < max; i++) {
        if (muse_link_get_state(l) == want) break;
        int wait = muse_link_step(l);
        if (wait > 0) fake_now_ms_val += (uint64_t)wait;
    }
    return muse_link_get_state(l);
}

int main(void) {
    muse_rng_set_source(test_rng, NULL);
    make_state_dir();

    /* ---------- store parsing ---------- */
    muse_pairing *p = NULL;
    CHECK("pairing parse ok",
          muse_pairing_parse(PAIRING_JSON, &p) == MUSE_STORE_OK && p);
    CHECK("pairing node_id",
          p && strcmp(muse_pairing_node_id(p), "gadget-1a2b3c") == 0);
    char root[256], host[256];
    muse_pairing_api_root(p, root, sizeof(root));
    muse_pairing_noise_host(p, host, sizeof(host));
    CHECK("api root allowlisted", strcmp(root, "https://api.muse.ai") == 0);
    CHECK("noise host allowlisted",
          strcmp(host, "hatch.metaaivm.com") == 0);
    muse_pairing_free(p);

    muse_pairing *bad = NULL;
    CHECK("pairing bad json invalid",
          muse_pairing_parse("{not json", &bad) == MUSE_STORE_INVALID);
    CHECK("pairing missing node_id invalid",
          muse_pairing_parse("{\"access_token\":\"a\",\"refresh_token\":\"r\"}",
                             &bad) == MUSE_STORE_INVALID);
    CHECK("pairing empty token invalid",
          muse_pairing_parse("{\"access_token\":\"\",\"refresh_token\":\"r\","
                             "\"node_id\":\"gadget-1a2b3c\"}",
                             &bad) == MUSE_STORE_INVALID);
    CHECK("pairing evil hosts fall back", ({
        muse_pairing *ep = NULL;
        muse_pairing_parse("{\"access_token\":\"a\",\"refresh_token\":\"r\","
                           "\"node_id\":\"gadget-1a2b3c\","
                           "\"api_url_v2\":\"https://evil.example\","
                           "\"noise_host\":\"evil.example\"}", &ep);
        char r2[256], h2[256];
        muse_pairing_api_root(ep, r2, sizeof(r2));
        muse_pairing_noise_host(ep, h2, sizeof(h2));
        int ok = strcmp(r2, "https://api.muse.ai") == 0 &&
                 strcmp(h2, "hatch.metaaivm.com") == 0;
        muse_pairing_free(ep);
        ok;
    }));

    muse_identity ident;
    CHECK("identity derive node_id",
          muse_identity_parse("{\"mac\":\"02:11:22:1a:2b:3c\"}", &ident) ==
                  MUSE_STORE_OK &&
              strcmp(ident.node_id, "gadget-1a2b3c") == 0);
    CHECK("identity bad invalid",
          muse_identity_parse("{}", &ident) == MUSE_STORE_INVALID);

    /* token update preserves other fields */
    write_state_file("pairing.json", PAIRING_JSON);
    muse_pairing *p2 = NULL;
    muse_store_load_pairing(state_dir, &p2);
    CHECK("pairing update tokens",
          p2 && muse_pairing_update_tokens(p2, state_dir, "mga_new",
                                           "mgr_new", 1800000000) == 0 &&
              strcmp(muse_pairing_access_token(p2), "mga_new") == 0 &&
              strcmp(muse_pairing_preferred_vm_id(p2), "vm-b") == 0);
    muse_pairing_free(p2);

    /* ---------- URL parse ---------- */
    int tls, port;
    char uh[256], up[512];
    CHECK("url parse wss",
          muse_url_parse("wss://hatch.metaaivm.com/v1/noise?vm_id=x",
                         &tls, uh, sizeof(uh), &port, up, sizeof(up)) == 0 &&
              tls == 1 && port == 443 &&
              strcmp(up, "/v1/noise?vm_id=x") == 0);
    CHECK("url parse rejects userinfo",
          muse_url_parse("https://user@api.muse.ai/", &tls, uh, sizeof(uh),
                         &port, up, sizeof(up)) != 0);

    /* ---------- vm id derivation / choice ---------- */
    char vid[128];
    muse_api_vm_session_id("", "wss://vm-abc.metaaivm.com/", vid,
                           sizeof(vid));
    CHECK("vm id from url label", strcmp(vid, "vm-abc") == 0);
    muse_api_vm_session_id("", "wss://bad_label.example/", vid, sizeof(vid));
    CHECK("vm id bad label empty", vid[0] == 0);
    {
        char long_id[200];
        memset(long_id, 'a', sizeof(long_id) - 1);
        long_id[sizeof(long_id) - 1] = 0;
        muse_api_vm_session_id(long_id, "", vid, sizeof(vid));
        CHECK("vm id never truncated", vid[0] == 0);
    }

    /* ---------- HTTP redirect rules ---------- */
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] =
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\n"
            "Content-Length: 0\r\n\r\n";
        srv.http_count = 1;
        muse_http_response resp;
        int rc = muse_http_request(fake_factory, &srv, fake_destroy, "GET",
                                   "https://api.muse.ai/fetch_vms",
                                   NULL, 0, NULL, 3000, &resp);
        CHECK("http cross-origin redirect not followed",
              rc == 0 && resp.status == 302 && srv.http_index == 1);
        muse_http_response_free(&resp);
    }
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] =
            "HTTP/1.1 307 Temporary\r\nLocation: /fetch_vms2\r\n"
            "Content-Length: 0\r\n\r\n";
        srv.http_responses[1] =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n";
        srv.http_count = 2;
        muse_http_response resp;
        int rc = muse_http_request(fake_factory, &srv, fake_destroy, "GET",
                                   "https://api.muse.ai/fetch_vms",
                                   NULL, 0, NULL, 3000, &resp);
        CHECK("http same-origin redirect + chunked body",
              rc == 0 && resp.status == 200 && resp.body &&
              strcmp(resp.body, "hello") == 0);
        muse_http_response_free(&resp);
    }

    /* ---------- full state machine: refresh->fetch->ws->noise->register */
    write_state_file("pairing.json", PAIRING_JSON); /* saved_at old */
    write_state_file("identity.json", "{\"mac\":\"02:11:22:1a:2b:3c\"}");
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] = /* refresh */
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 67\r\n\r\n"
            "{\"access_token\":\"mga_new_access\","
            "\"refresh_token\":\"mgr_new_refresh\"}";
        srv.http_responses[1] = /* fetch_vms */
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 172\r\n\r\n"
            "{\"vm_list\":["
            "{\"vm_id\":\"vm-a\",\"vm_url\":\"wss://vm-a.example/\","
            "\"vm_auth_token\":\"tok-a\",\"default\":true},"
            "{\"vm_id\":\"vm-b\",\"vm_url\":\"wss://vm-b.example/\","
            "\"vm_auth_token\":\"tok-b\"}]}";
        srv.http_count = 2;
        srv.send_invoke_after_register = 1;
        srv.ping_before_msg2 = 1;
        srv.fragment_msg2 = 1;
        srv.msg2_payload = 1;
        muse_link *l = make_link(&srv);
        muse_link_state st = drive(l, MUSE_LINK_IDLE, 30);
        CHECK("state machine reaches IDLE (ping+fragmented msg2+payload)",
              st == MUSE_LINK_IDLE);
        {
            char logpath[512];
            snprintf(logpath, sizeof(logpath), "%s/link.log", state_dir);
            char *log = NULL; size_t log_len = 0;
            int log_ok = muse_file_read(logpath, &log, &log_len) == 0 &&
                log && strstr(log, "Noise diag recv rn=101") != NULL &&
                strstr(log, "read_msg2 rc=5") != NULL &&
                strstr(log, "msg3_len=64 send3_rc=0") != NULL;
            CHECK("link.log Noise diag steps", log_ok);
            free(log);
        }
        CHECK("refresh request shape",
              strstr(srv.http_requests[0],
                     "POST /device_token/refresh") != NULL &&
              strstr(srv.http_requests[0],
                     "Authorization: Bearer hatch_refresh:mgr_old_refresh")
                  != NULL &&
              strstr(srv.http_requests[0], "\"device_id\":\"gadget-1a2b3c\"")
                  != NULL);
        CHECK("fetch_vms used new token",
              strstr(srv.http_requests[1], "GET /fetch_vms") != NULL &&
              strstr(srv.http_requests[1],
                     "Authorization: Bearer mga_new_access") != NULL);
        CHECK("preferred vm chosen + bearer on upgrade",
              srv.current_ws &&
              strstr(srv.current_ws->request, "vm_id=vm-b") != NULL &&
              strstr(srv.current_ws->request, "Authorization: Bearer tok-b")
                  != NULL);
        CHECK("link.register sent",
              srv.current_ws &&
              strstr(srv.current_ws->register_json, "link.register") &&
              strstr(srv.current_ws->register_json,
                     "\"node_id\":\"gadget-1a2b3c\""));
        /* invoke was answered with link.result */
        muse_link_step(l);
        CHECK("invoke answered with link.result",
              srv.current_ws &&
              strstr(srv.current_ws->last_control_json, "link.result") &&
              strstr(srv.current_ws->last_control_json, "inv-1"));
        /* ---- chat turn: subscribe + POST + NDJSON deltas ---- */
        CHECK("send_chat queued",
              muse_link_send_chat(l, "今日摘要") == 0 &&
              muse_link_send_chat(l, "second") == -1);
        char reply[4096] = "";
        int got_done = 0, got_error = 0;
        for (int i = 0; i < 40 && !got_done && !got_error; i++) {
            muse_link_step(l);
            muse_chat_event ev;
            while (muse_link_chat_poll(l, &ev)) {
                if (ev.type == MUSE_CHAT_DELTA)
                    strncat(reply, ev.text, sizeof(reply) - strlen(reply) - 1);
                if (ev.type == MUSE_CHAT_DONE) {
                    got_done = 1;
                    if (ev.text[0])
                        snprintf(reply, sizeof(reply), "%s", ev.text);
                }
                if (ev.type == MUSE_CHAT_ERROR) got_error = 1;
                free(ev.text);
            }
        }
        CHECK("chat reply accumulated", got_done && !got_error &&
              strcmp(reply, "你好，世界") == 0);
        CHECK("chat POST body shape",
              srv.current_ws &&
              strstr(srv.current_ws->chat_body, "今日摘要") != NULL &&
              strstr(srv.current_ws->chat_body,
                     "\"device_id\":\"gadget-1a2b3c\"") != NULL &&
              strstr(srv.current_ws->chat_body,
                     "\"output_modality\":\"text\"") != NULL);
        CHECK("chat not busy after done", !muse_link_chat_busy(l));
        /* ---- voice turn: WAV note + voice modality + TTS MP3 ---- */
        {
            const uint8_t wav[] = "RIFF....WAVEfmt fake-pcm-data";
            CHECK("send_voice queued",
                  muse_link_send_voice(l, wav, sizeof(wav) - 1) == 0 &&
                  muse_link_send_chat(l, "x") == -1);
            int v_done = 0, v_audio = 0;
            size_t audio_len = 0;
            char audio_head[16] = "";
            for (int i = 0; i < 60 && !v_audio; i++) {
                muse_link_step(l);
                muse_chat_event ev;
                while (muse_link_chat_poll(l, &ev)) {
                    if (ev.type == MUSE_CHAT_DONE) v_done = 1;
                    if (ev.type == MUSE_CHAT_AUDIO) {
                        v_audio = 1;
                        audio_len = ev.data_len;
                        snprintf(audio_head, sizeof(audio_head),
                                 "%.*s", (int)(ev.data_len < 14
                                                   ? ev.data_len : 14),
                                 (const char *)ev.data);
                    }
                    free(ev.text);
                    free(ev.data);
                }
            }
            CHECK("voice reply done + TTS audio event",
                  v_done && v_audio && audio_len == 14 &&
                  strcmp(audio_head, "ID3fakemp3data") == 0);
            CHECK("voice POST body shape",
                  srv.current_ws &&
                  strstr(srv.current_ws->chat_body,
                         "\"output_modality\":\"voice\"") != NULL &&
                  strstr(srv.current_ws->chat_body,
                         "\"mime_type\":\"audio/wav\"") != NULL &&
                  strstr(srv.current_ws->chat_body,
                         "\"data_base64\":\"") != NULL);
            CHECK("TTS legacy fallback after 404",
                  srv.current_ws && srv.current_ws->tts_requests == 2 &&
                  strstr(srv.current_ws->tts_path,
                         "/voice/tts-stream?message_id=a1") != NULL);
        }
        /* ---- approvals.snapshot: pending 1 -> 0 ---- */
        {
            /* real schema keys seen on device 2026-12-19:
             * emitted_at_ms/pending_approvals/recent_approvals/
             * schema_version; recent must not count as pending */
            const char *ap1 =
                "{\"type\":\"event\",\"event\":\"approvals.snapshot\","
                "\"payload\":{\"emitted_at_ms\":1797669321000,"
                "\"pending_approvals\":[{\"title\":\"GitHub 寫入\","
                "\"id\":\"ap-1\"}],"
                "\"recent_approvals\":[{\"title\":\"old\"}],"
                "\"schema_version\":1}}\n";
            const char *ap0 =
                "{\"type\":\"event\",\"event\":\"approvals.snapshot\","
                "\"payload\":{\"emitted_at_ms\":1797669322000,"
                "\"pending_approvals\":[],"
                "\"recent_approvals\":[{\"title\":\"GitHub 寫入\"}],"
                "\"schema_version\":1}}\n";
            server_send_chunk(srv.current_ws, srv.current_ws->chat_sub_stream_id, ap1, strlen(ap1));
            int seen1 = 0; char ap_title[128] = "";
            for (int i = 0; i < 10 && !seen1; i++) {
                muse_link_step(l);
                muse_chat_event ev;
                while (muse_link_chat_poll(l, &ev)) {
                    if (ev.type == MUSE_CHAT_APPROVALS &&
                        ev.value == 1) {
                        seen1 = 1;
                        snprintf(ap_title, sizeof(ap_title), "%s",
                                 ev.text);
                    }
                    free(ev.text); free(ev.data);
                }
            }
            CHECK("approvals pending=1 + title",
                  seen1 && strcmp(ap_title, "GitHub 寫入") == 0);
            server_send_chunk(srv.current_ws, srv.current_ws->chat_sub_stream_id, ap0, strlen(ap0));
            int seen0 = 0;
            for (int i = 0; i < 10 && !seen0; i++) {
                muse_link_step(l);
                muse_chat_event ev;
                while (muse_link_chat_poll(l, &ev)) {
                    if (ev.type == MUSE_CHAT_APPROVALS &&
                        ev.value == 0)
                        seen0 = 1;
                    free(ev.text); free(ev.data);
                }
            }
            CHECK("approvals pending back to 0", seen0);
        }
        /* ---- presence (00.65): idle agent/task status ---- */
        {
            const char *seq =
                "{\"type\":\"event\",\"event\":\"agent.status\","
                "\"payload\":{\"activity_code\":\"working\","
                "\"activity_text\":\"Searching weather\","
                "\"is_thread\":false}}\n"
                "{\"type\":\"event\",\"event\":\"agent.status\","
                "\"payload\":{\"activity_code\":\"working\","
                "\"activity_text\":\"Side chat\",\"is_thread\":true}}\n"
                "{\"type\":\"event\",\"event\":\"agent.status\","
                "\"payload\":{\"activity_code\":\"needs_approval\","
                "\"activity_text\":\"Needs approval\"}}\n"
                "{\"type\":\"event\",\"event\":\"agent.status\","
                "\"payload\":{\"activity_code\":\"online\","
                "\"activity_text\":\"online\",\"is_thread\":false}}\n"
                "{\"type\":\"event\",\"event\":\"task.status\","
                "\"payload\":{\"status\":\"running\"}}\n"
                "{\"type\":\"event\",\"event\":\"task.status\","
                "\"payload\":{\"status\":\"completed\"}}\n"
                "{\"type\":\"event\",\"event\":\"agent.status\","
                "\"payload\":{\"activity_code\":\"out_of_credits\"}}\n";
            server_send_chunk(srv.current_ws,
                              srv.current_ws->chat_sub_stream_id,
                              seq, strlen(seq));
            int vals[8], nv = 0;
            char first_text[128] = "";
            for (int i = 0; i < 10 && nv < 6; i++) {
                muse_link_step(l);
                muse_chat_event ev;
                while (muse_link_chat_poll(l, &ev)) {
                    if (ev.type == MUSE_CHAT_PRESENCE && nv < 8) {
                        if (nv == 0)
                            snprintf(first_text, sizeof(first_text),
                                     "%s", ev.text);
                        vals[nv++] = ev.value;
                    }
                    free(ev.text); free(ev.data);
                }
            }
            CHECK("presence busy/approval/idle/busy/done/credits",
                  nv == 6 &&
                  vals[0] == MUSE_PRESENCE_BUSY &&
                  vals[1] == MUSE_PRESENCE_APPROVAL &&
                  vals[2] == MUSE_PRESENCE_IDLE &&
                  vals[3] == MUSE_PRESENCE_BUSY &&
                  vals[4] == MUSE_PRESENCE_DONE &&
                  vals[5] == MUSE_PRESENCE_NO_CREDITS &&
                  strcmp(first_text, "Searching weather") == 0);
        }
        {
            char logpath[512];
            snprintf(logpath, sizeof(logpath), "%s/link.log", state_dir);
            char *log = NULL; size_t log_len = 0;
            int log_ok = muse_file_read(logpath, &log, &log_len) == 0 &&
                log && strstr(log, "chat diag subscribe status=200") &&
                strstr(log, "chat diag sent") &&
                strstr(log, "chat diag ack seen") &&
                strstr(log, "event=delta.text_append") &&
                strstr(log, "match=yes") &&
                strstr(log, "chat diag done") &&
                strstr(log, "chat diag presence") &&
                !strstr(log, "Searching weather") &&
                !strstr(log, "你好");
            CHECK("link.log chat diag (no chat content)", log_ok);
            free(log);
        }
        muse_link_destroy(l);
    }

    /* ---------- unpaired ---------- */
    {
        char path[512];
        snprintf(path, sizeof(path), "%s/pairing.json", state_dir);
        unlink(path);
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        muse_link *l = make_link(&srv);
        muse_link_step(l);
        CHECK("no pairing -> UNPAIRED, no network",
              muse_link_get_state(l) == MUSE_LINK_UNPAIRED &&
              srv.http_index == 0 && srv.ws_connections == 0);
        muse_link_destroy(l);
    }

    /* ---------- invalid pairing ---------- */
    write_state_file("pairing.json", "{\"access_token\":\"a\"}");
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        muse_link *l = make_link(&srv);
        muse_link_step(l);
        CHECK("invalid pairing state",
              muse_link_get_state(l) == MUSE_LINK_INVALID_PAIRING);
        muse_link_destroy(l);
    }

    /* ---------- refresh 401 -> AUTH_REJECTED ---------- */
    write_state_file("pairing.json", PAIRING_JSON);
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] =
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        srv.http_count = 1;
        muse_link *l = make_link(&srv);
        muse_link_state st = drive(l, MUSE_LINK_AUTH_REJECTED, 10);
        CHECK("refresh 401 -> AUTH_REJECTED",
              st == MUSE_LINK_AUTH_REJECTED);
        muse_link_destroy(l);
    }

    /* ---------- WSS 502 -> wake + backoff ---------- */
    {
        /* fresh pairing so refresh is skipped */
        char fresh[1024];
        snprintf(fresh, sizeof(fresh),
                 "{\"access_token\":\"mga_a\",\"refresh_token\":\"mgr_r\","
                 "\"node_id\":\"gadget-1a2b3c\","
                 "\"noise_host\":\"hatch.metaaivm.com\","
                 "\"access_token_saved_at\":%lld}",
                 (long long)fake_now_unix_val);
        write_state_file("pairing.json", fresh);
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] = /* fetch_vms */
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            "{\"vm_list\":[{\"vm_id\":\"vm-a\","
            "\"vm_url\":\"wss://vm-a.example/\","
            "\"vm_auth_token\":\"tok-a\",\"default\":true}]}";
        srv.http_responses[1] = /* wake */
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        srv.http_count = 2;
        srv.ws_upgrade_status = 502;
        muse_link *l = make_link(&srv);
        muse_link_state st = drive(l, MUSE_LINK_BACKOFF, 20);
        CHECK("wss 502 -> backoff", st == MUSE_LINK_BACKOFF);
        CHECK("wake sent after 502",
              srv.http_index == 2 &&
              strstr(srv.http_requests[1], "POST /vm/wake") != NULL &&
              strstr(srv.http_requests[1], "\"vm_id\":\"vm-a\"") != NULL);
        muse_link_destroy(l);
    }

    /* ---------- unpaired event ---------- */
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] =
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            "{\"vm_list\":[{\"vm_id\":\"vm-a\","
            "\"vm_url\":\"wss://vm-a.example/\","
            "\"vm_auth_token\":\"tok-a\",\"default\":true}]}";
        srv.http_count = 1;
        srv.send_unpaired_after_register = 1;
        muse_link *l = make_link(&srv);
        for (int i = 0; i < 30 &&
             muse_link_get_state(l) != MUSE_LINK_UNPAIRED_REMOTE; i++)
            muse_link_step(l);
        CHECK("link.unpaired -> UNPAIRED_REMOTE",
              muse_link_get_state(l) == MUSE_LINK_UNPAIRED_REMOTE);
        muse_link_destroy(l);
    }

    /* ---------- transport error propagation + link.log ---------- */
    {
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.connect_error = "TLS handshake failed (-0x7780 api.muse.ai)";
        muse_http_response resp;
        int rc = muse_http_request(fake_factory, &srv, fake_destroy, "GET",
                                   "https://api.muse.ai/fetch_vms",
                                   NULL, 0, NULL, 3000, &resp);
        CHECK("http error propagated",
              rc != 0 && resp.status == 0 &&
              strstr(resp.error, "TLS handshake failed (-0x7780") != NULL);
    }
    {
        /* fresh pairing: refresh skipped, fetch_vms hits transport */
        char fresh[1024];
        snprintf(fresh, sizeof(fresh),
                 "{\"access_token\":\"mga_secret_access\","
                 "\"refresh_token\":\"mgr_secret_refresh\","
                 "\"node_id\":\"gadget-1a2b3c\","
                 "\"api_url_v2\":\"https://api.muse.ai\","
                 "\"noise_host\":\"hatch.metaaivm.com\","
                 "\"access_token_saved_at\":%lld}",
                 (long long)fake_now_unix_val);
        write_state_file("pairing.json", fresh);
        char logpath[512];
        snprintf(logpath, sizeof(logpath), "%s/link.log", state_dir);
        remove(logpath);
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.connect_error = "DNS failed for api.muse.ai (resolver=0x1 gai=-2)";
        muse_link *l = make_link(&srv);
        muse_link_state st = drive(l, MUSE_LINK_BACKOFF, 20);
        CHECK("fetch_vms detail shows transport error",
              st == MUSE_LINK_BACKOFF &&
              strstr(muse_link_detail(l),
                     "fetch_vms: DNS failed for api.muse.ai") != NULL);
        muse_link_destroy(l);
        char *log = NULL;
        size_t log_len = 0;
        int log_ok = muse_file_read(logpath, &log, &log_len) == 0 && log &&
                     strstr(log, "state=backoff") != NULL &&
                     strstr(log, "DNS failed for api.muse.ai") != NULL &&
                     strstr(log, "mga_secret_access") == NULL &&
                     strstr(log, "mgr_secret_refresh") == NULL;
        CHECK("link.log written without tokens", log_ok);
        free(log);
    }

    /* ---------- WSS 403 diagnostics ---------- */
    {
        char fresh[1024];
        snprintf(fresh, sizeof(fresh),
                 "{\"access_token\":\"mga_a\",\"refresh_token\":\"mgr_r\","
                 "\"node_id\":\"gadget-1a2b3c\","
                 "\"noise_host\":\"hatch.metaaivm.com\","
                 "\"access_token_saved_at\":%lld}",
                 (long long)fake_now_unix_val);
        write_state_file("pairing.json", fresh);
        char logpath[512];
        snprintf(logpath, sizeof(logpath), "%s/link.log", state_dir);
        remove(logpath);
        fake_server srv;
        memset(&srv, 0, sizeof(srv));
        srv.http_responses[0] =
            "HTTP/1.1 200 OK\r\nContent-Length: 107\r\n\r\n"
            "{\"vm_list\":[{\"vm_id\":\"vm-a\","
            "\"vm_url\":\"wss://vm-a.example/\","
            "\"vm_auth_token\":\"tok-secret-a\",\"default\":true}]}";
        srv.http_count = 1;
        srv.ws_upgrade_status = 403;
        srv.ws_upgrade_response =
            "HTTP/1.1 403 Forbidden\r\n"
            "WWW-Authenticate: Bearer error=\"insufficient_scope\"\r\n"
            "X-Backend-Error-Code: vm_not_allowed\r\n"
            "Content-Length: 27\r\n\r\n"
            "{\"error\":\"not allowed now\"}";
        muse_link *l = make_link(&srv);
        muse_link_state st = drive(l, MUSE_LINK_BACKOFF, 20);
        CHECK("wss 403 detail has diag",
              st == MUSE_LINK_BACKOFF &&
              strstr(muse_link_detail(l), "HTTP 403") != NULL &&
              strstr(muse_link_detail(l), "vm_not_allowed") != NULL &&
              strstr(muse_link_detail(l), "not allowed now") != NULL &&
              strstr(muse_link_detail(l), "tok-secret-a") == NULL);
        muse_link_destroy(l);
        char *log = NULL;
        size_t log_len = 0;
        int log_ok = muse_file_read(logpath, &log, &log_len) == 0 && log &&
                     strstr(log, "WSS diag vm_count=1") != NULL &&
                     strstr(log, "vm_id=vm-a") != NULL &&
                     strstr(log, "token_len=12") != NULL &&
                     strstr(log, "noise_host=hatch.metaaivm.com") != NULL &&
                     strstr(log, "tok-secret-a") == NULL;
        CHECK("link.log WSS diag without token", log_ok);
        free(log);
    }

    printf("\n%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
