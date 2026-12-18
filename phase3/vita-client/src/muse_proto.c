#include "muse_proto.h"
#include "muse_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------ CipherState */
void muse_cipher_init(muse_cipher_state *cs, const uint8_t key[32]) {
    memcpy(cs->key, key, 32); cs->has_key = 1; cs->nonce = 0;
}
void muse_cipher_init_empty(muse_cipher_state *cs) {
    memset(cs->key, 0, 32); cs->has_key = 0; cs->nonce = 0;
}
static void nonce_bytes(muse_cipher_state *cs, uint8_t nonce[12]) {
    memset(nonce, 0, 4);
    uint64_t n = cs->nonce++;
    for (int i = 0; i < 8; i++) nonce[4+i] = (uint8_t)(n >> (56 - 8*i));
}
size_t muse_cipher_encrypt(muse_cipher_state *cs, const uint8_t *ad,
                           size_t adlen, const uint8_t *pt, size_t len,
                           uint8_t *out) {
    if (!cs->has_key) { if (len) memcpy(out, pt, len); return len; }
    uint8_t nonce[12]; nonce_bytes(cs, nonce);
    muse_aes256_gcm_encrypt(cs->key, nonce, ad, adlen, pt, len, out);
    return len + 16;
}
int muse_cipher_decrypt(muse_cipher_state *cs, const uint8_t *ad,
                        size_t adlen, const uint8_t *ct, size_t len,
                        uint8_t *out) {
    if (!cs->has_key) { if (len) memcpy(out, ct, len); return (int)len; }
    uint8_t nonce[12]; nonce_bytes(cs, nonce);
    if (muse_aes256_gcm_decrypt(cs->key, nonce, ad, adlen, ct, len, out))
        return MUSE_ERR;
    return (int)(len - 16);
}

/* ------------------------------------------------ Noise XX */
static void noise_hkdf(const uint8_t ck[32], const uint8_t *ikm, size_t ikmlen,
                       uint8_t out1[32], uint8_t out2[32]) {
    uint8_t temp[32], one = 1, two = 2;
    muse_hmac_sha256(ck, 32, ikm, ikmlen, temp);
    muse_hmac_sha256(temp, 32, &one, 1, out1);
    muse_hmac_sha256_2(temp, 32, out1, 32, &two, 1, out2);
}
static void mix_hash(muse_noise_xx *n, const uint8_t *data, size_t len) {
    muse_sha256_ctx ctx; muse_sha256_init(&ctx);
    muse_sha256_update(&ctx, n->h, 32);
    if (len) muse_sha256_update(&ctx, data, len);
    muse_sha256_final(&ctx, n->h);
}
static void mix_key(muse_noise_xx *n, const uint8_t ikm[32]) {
    uint8_t temp_k[32];
    noise_hkdf(n->ck, ikm, 32, n->ck, temp_k);
    muse_cipher_init(&n->cipher, temp_k);
}
static size_t encrypt_and_hash(muse_noise_xx *n, const uint8_t *pt, size_t len,
                               uint8_t *out) {
    size_t written = muse_cipher_encrypt(&n->cipher, n->h, 32, pt, len, out);
    mix_hash(n, out, written);
    return written;
}
static int decrypt_and_hash(muse_noise_xx *n, const uint8_t *ct, size_t len,
                            uint8_t *out) {
    /* Payload may be discarded (out == NULL, e.g. msg2 payload the
     * caller does not need); decrypt into scratch so the tag is
     * still verified instead of writing through NULL. */
    uint8_t *scratch = NULL;
    if (!out) {
        scratch = malloc(len ? len : 1);
        if (!scratch) return MUSE_ERR;
        out = scratch;
    }
    int r = muse_cipher_decrypt(&n->cipher, n->h, 32, ct, len, out);
    free(scratch);
    if (r < 0) return MUSE_ERR;
    mix_hash(n, ct, len);
    return r;
}
static int noise_init(muse_noise_xx *n, int initiator,
                      const uint8_t s_priv[32], const uint8_t e_priv[32]) {
    static const char name[] = "Noise_XX_25519_AESGCM_SHA256";
    memset(n->h, 0, 32); memcpy(n->h, name, sizeof(name) - 1);
    memcpy(n->ck, n->h, 32);
    muse_cipher_init_empty(&n->cipher);
    mix_hash(n, NULL, 0); /* empty prologue */
    memcpy(n->s_priv, s_priv, 32); memcpy(n->e_priv, e_priv, 32);
    n->initiator = initiator;
    if (muse_x25519_base(n->s_pub, s_priv)) return MUSE_ERR;
    if (muse_x25519_base(n->e_pub, e_priv)) return MUSE_ERR;
    return MUSE_OK;
}
int muse_noise_initiator_init(muse_noise_xx *n, const uint8_t s[32],
                              const uint8_t e[32]) {
    return noise_init(n, 1, s, e);
}
int muse_noise_responder_init(muse_noise_xx *n, const uint8_t s[32],
                              const uint8_t e[32]) {
    return noise_init(n, 0, s, e);
}
int muse_noise_write_msg1(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out) {
    mix_hash(n, n->e_pub, 32);
    memcpy(out, n->e_pub, 32);
    return 32 + (int)encrypt_and_hash(n, payload, len, out + 32);
}
int muse_noise_read_msg1(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out) {
    if (len < 32) return MUSE_ERR;
    memcpy(n->re_pub, msg, 32);
    mix_hash(n, n->re_pub, 32);
    return decrypt_and_hash(n, msg + 32, len - 32, payload_out);
}
int muse_noise_write_msg2(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out) {
    uint8_t dh[32];
    mix_hash(n, n->e_pub, 32);
    memcpy(out, n->e_pub, 32);
    if (muse_x25519(dh, n->e_priv, n->re_pub)) return MUSE_ERR;  /* ee */
    mix_key(n, dh);
    size_t w = encrypt_and_hash(n, n->s_pub, 32, out + 32);
    if (muse_x25519(dh, n->s_priv, n->re_pub)) return MUSE_ERR;  /* es */
    mix_key(n, dh);
    w += encrypt_and_hash(n, payload, len, out + 32 + w);
    return 32 + (int)w;
}
int muse_noise_read_msg2(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out) {
    if (len < 32 + 48 + 16) return MUSE_ERR;
    uint8_t dh[32];
    memcpy(n->re_pub, msg, 32);
    mix_hash(n, n->re_pub, 32);
    if (muse_x25519(dh, n->e_priv, n->re_pub)) return MUSE_ERR;  /* ee */
    mix_key(n, dh);
    if (decrypt_and_hash(n, msg + 32, 48, n->rs_pub) != 32) return MUSE_ERR;
    if (muse_x25519(dh, n->e_priv, n->rs_pub)) return MUSE_ERR;  /* es */
    mix_key(n, dh);
    return decrypt_and_hash(n, msg + 80, len - 80, payload_out);
}
int muse_noise_write_msg3(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out) {
    uint8_t dh[32];
    size_t w = encrypt_and_hash(n, n->s_pub, 32, out);
    if (muse_x25519(dh, n->s_priv, n->re_pub)) return MUSE_ERR;  /* se */
    mix_key(n, dh);
    w += encrypt_and_hash(n, payload, len, out + w);
    return (int)w;
}
int muse_noise_read_msg3(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out) {
    if (len < 48 + 16) return MUSE_ERR;
    uint8_t dh[32];
    if (decrypt_and_hash(n, msg, 48, n->rs_pub) != 32) return MUSE_ERR;
    if (muse_x25519(dh, n->e_priv, n->rs_pub)) return MUSE_ERR;  /* se */
    mix_key(n, dh);
    return decrypt_and_hash(n, msg + 48, len - 48, payload_out);
}
void muse_noise_split(muse_noise_xx *n, muse_cipher_state *send,
                      muse_cipher_state *recv) {
    uint8_t k1[32], k2[32];
    noise_hkdf(n->ck, NULL, 0, k1, k2);
    if (n->initiator) {
        muse_cipher_init(send, k1); muse_cipher_init(recv, k2);
    } else {
        muse_cipher_init(recv, k1); muse_cipher_init(send, k2);
    }
}

/* ------------------------------------------------ protobuf wire */
static int put_varint(uint8_t *out, size_t cap, uint64_t v) {
    int n = 0;
    do {
        if ((size_t)n >= cap) return MUSE_ERR_SPACE;
        uint8_t b = v & 0x7f; v >>= 7;
        out[n++] = v ? (b | 0x80) : b;
    } while (v);
    return n;
}
static int put_field_varint(uint8_t *out, size_t cap, int num, uint64_t v) {
    int a = put_varint(out, cap, (uint64_t)num << 3);
    if (a < 0) return a;
    int b = put_varint(out + a, cap - a, v);
    return b < 0 ? b : a + b;
}
static int put_field_bytes(uint8_t *out, size_t cap, int num,
                           const uint8_t *data, size_t len) {
    int a = put_varint(out, cap, ((uint64_t)num << 3) | 2);
    if (a < 0) return a;
    int b = put_varint(out + a, cap - a, len);
    if (b < 0) return b;
    if (cap - a - b < len) return MUSE_ERR_SPACE;
    if (len) memcpy(out + a + b, data, len);
    return a + b + (int)len;
}
static int read_varint(const uint8_t *data, size_t len, size_t *pos,
                       uint64_t *out) {
    uint64_t result = 0; int shift = 0;
    while (*pos < len && shift < 64) {
        uint8_t b = data[(*pos)++];
        result |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) { *out = result; return MUSE_OK; }
        shift += 7;
    }
    return MUSE_ERR;
}
/* iterate fields; cb returns nonzero to stop */
typedef int (*field_cb)(int num, int wire, uint64_t varint,
                        const uint8_t *bytes, size_t len, void *ctx);
static int parse_fields(const uint8_t *data, size_t len, field_cb cb, void *ctx) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t key;
        if (read_varint(data, len, &pos, &key)) return MUSE_ERR;
        int num = (int)(key >> 3), wire = (int)(key & 7);
        if (wire == 0) {
            uint64_t v;
            if (read_varint(data, len, &pos, &v)) return MUSE_ERR;
            if (cb(num, wire, v, NULL, 0, ctx)) return MUSE_OK;
        } else if (wire == 2) {
            uint64_t l;
            if (read_varint(data, len, &pos, &l)) return MUSE_ERR;
            if (l > len - pos) return MUSE_ERR;
            if (cb(num, wire, 0, data + pos, (size_t)l, ctx)) return MUSE_OK;
            pos += (size_t)l;
        } else return MUSE_ERR;
    }
    return MUSE_OK;
}
struct get_ctx { int field; int found; uint64_t varint;
                 const uint8_t *bytes; size_t len; };
static int get_cb(int num, int wire, uint64_t v, const uint8_t *b,
                  size_t len, void *ctx_) {
    struct get_ctx *c = ctx_;
    if (num == c->field) {
        c->found = 1; c->varint = v; c->bytes = b; c->len = len;
        (void)wire;
        return 1;
    }
    return 0;
}
int muse_proto_get_bytes(const uint8_t *data, size_t len, int field,
                         const uint8_t **out, size_t *out_len) {
    struct get_ctx c = {field, 0, 0, NULL, 0};
    if (parse_fields(data, len, get_cb, &c)) return MUSE_ERR;
    if (!c.found) return 0;
    *out = c.bytes; *out_len = c.len;
    return 1;
}
int muse_proto_get_varint(const uint8_t *data, size_t len, int field,
                          uint64_t *out) {
    struct get_ctx c = {field, 0, 0, NULL, 0};
    if (parse_fields(data, len, get_cb, &c)) return MUSE_ERR;
    if (!c.found) return 0;
    *out = c.varint;
    return 1;
}

/* ------------------------------------------------ chunk framing */
int muse_encode_noise_frame(int64_t chunk_id, uint32_t chunk_index,
                            uint32_t total_chunks, const uint8_t *payload,
                            size_t payload_len, uint8_t *out, size_t out_cap) {
    size_t w = 0; int r;
    if (chunk_id != 0) {
        r = put_field_varint(out + w, out_cap - w, 1, (uint64_t)chunk_id);
        if (r < 0) return r;
        w += r;
    }
    if (chunk_index != 0) {
        r = put_field_varint(out + w, out_cap - w, 2, chunk_index);
        if (r < 0) return r;
        w += r;
    }
    if (total_chunks != 0) {
        r = put_field_varint(out + w, out_cap - w, 3, total_chunks);
        if (r < 0) return r;
        w += r;
    }
    if (payload_len) {
        r = put_field_bytes(out + w, out_cap - w, 4, payload, payload_len);
        if (r < 0) return r;
        w += r;
    }
    return (int)w;
}
int muse_decode_noise_frame(const uint8_t *frame, size_t len,
                            int64_t *chunk_id, uint32_t *chunk_index,
                            uint32_t *total_chunks,
                            const uint8_t **payload, size_t *payload_len) {
    uint64_t v;
    *chunk_id = 0; *chunk_index = 0; *total_chunks = 1;
    *payload = NULL; *payload_len = 0;
    int r = muse_proto_get_varint(frame, len, 1, &v);
    if (r < 0) return MUSE_ERR;
        if (r) *chunk_id = (int64_t)v;
    r = muse_proto_get_varint(frame, len, 2, &v);
    if (r < 0) return MUSE_ERR;
        if (r) *chunk_index = (uint32_t)v;
    r = muse_proto_get_varint(frame, len, 3, &v);
    if (r < 0) return MUSE_ERR;
        if (r) *total_chunks = (uint32_t)v;
    r = muse_proto_get_bytes(frame, len, 4, payload, payload_len);
    if (r < 0) return MUSE_ERR;
    return MUSE_OK;
}

/* ------------------------------------------------ service envelope */
int muse_encode_app_request(const char *verb, const char *path,
                            const muse_header *headers, size_t nheaders,
                            const uint8_t *body, size_t body_len,
                            int end_body, uint8_t *out, size_t out_cap) {
    size_t w = 0; int r;
    if (verb && *verb) {
        r = put_field_bytes(out+w, out_cap-w, 1, (const uint8_t*)verb, strlen(verb));
        if (r < 0) return r;
        w += r;
    }
    if (path && *path) {
        r = put_field_bytes(out+w, out_cap-w, 2, (const uint8_t*)path, strlen(path));
        if (r < 0) return r;
        w += r;
    }
    for (size_t i = 0; i < nheaders; i++) {
        uint8_t hdr[512]; size_t hw = 0;
        if (*headers[i].key) {
            r = put_field_bytes(hdr+hw, sizeof(hdr)-hw, 1,
                                (const uint8_t*)headers[i].key, strlen(headers[i].key));
            if (r < 0) return r;
        hw += r;
        }
        if (*headers[i].value) {
            r = put_field_bytes(hdr+hw, sizeof(hdr)-hw, 2,
                                (const uint8_t*)headers[i].value, strlen(headers[i].value));
            if (r < 0) return r;
        hw += r;
        }
        r = put_field_bytes(out+w, out_cap-w, 3, hdr, hw);
        if (r < 0) return r;
        w += r;
    }
    if (body_len) {
        r = put_field_bytes(out+w, out_cap-w, 4, body, body_len);
        if (r < 0) return r;
        w += r;
    }
    if (end_body) {
        r = put_field_varint(out+w, out_cap-w, 5, 1);
        if (r < 0) return r;
        w += r;
    }
    return (int)w;
}
static int encode_service_frame(int64_t stream_id, int field,
                                const uint8_t *inner, size_t len,
                                uint8_t *out, size_t out_cap) {
    size_t w = 0; int r;
    if (stream_id != 0) {
        r = put_field_varint(out, out_cap, 1, (uint64_t)stream_id);
        if (r < 0) return r;
        w += r;
    }
    r = put_field_bytes(out + w, out_cap - w, field, inner, len);
    if (r < 0) return r;
    return (int)(w + r);
}
int muse_encode_service_frame_request(int64_t stream_id,
                                      const uint8_t *app_request, size_t len,
                                      uint8_t *out, size_t out_cap) {
    return encode_service_frame(stream_id, 2, app_request, len, out, out_cap);
}
int muse_encode_service_frame_body_chunk(int64_t stream_id,
                                         const uint8_t *data, size_t len,
                                         int end_body,
                                         uint8_t *out, size_t out_cap) {
    /* inner BodyChunk may be large; build header then append in place */
    size_t w = 0; int r;
    if (stream_id != 0) {
        r = put_field_varint(out, out_cap, 1, (uint64_t)stream_id);
        if (r < 0) return r;
        w += r;
    }
    /* compute inner length */
    uint8_t inner_hdr[32]; size_t iw = 0;
    if (len) {
        r = put_varint(inner_hdr + iw, sizeof(inner_hdr) - iw, (1 << 3) | 2);
        if (r < 0) return r;
        iw += r;
        r = put_varint(inner_hdr + iw, sizeof(inner_hdr) - iw, len);
        if (r < 0) return r;
        iw += r;
    }
    size_t inner_len = iw + len + (end_body ? 2 : 0);
    r = put_varint(out + w, out_cap - w, (4 << 3) | 2);
    if (r < 0) return r;
        w += r;
    r = put_varint(out + w, out_cap - w, inner_len);
    if (r < 0) return r;
        w += r;
    if (out_cap - w < inner_len) return MUSE_ERR_SPACE;
    memcpy(out + w, inner_hdr, iw); w += iw;
    if (len) memcpy(out + w, data, len);
    w += len;
    if (end_body) { out[w++] = (2 << 3); out[w++] = 1; }
    return (int)w;
}
int muse_encode_service_request(int service, const uint8_t *payload,
                                size_t len, uint8_t *out, size_t out_cap) {
    size_t w = 0; int r;
    if (service != MUSE_SERVICE_DAEMON) {
        r = put_field_varint(out, out_cap, 1, (uint64_t)service);
        if (r < 0) return r;
        w += r;
    }
    if (len) {
        r = put_field_bytes(out + w, out_cap - w, 2, payload, len);
        if (r < 0) return r;
        w += r;
    }
    return (int)w;
}
int muse_decode_service_response(const uint8_t *data, size_t len,
                                 const uint8_t **frame, size_t *frame_len) {
    int r = muse_proto_get_bytes(data, len, 1, frame, frame_len);
    if (r < 0) return MUSE_ERR;
    if (!r) { *frame = NULL; *frame_len = 0; }
    return MUSE_OK;
}
int muse_decode_service_frame(const uint8_t *data, size_t len,
                              int64_t *stream_id, muse_frame_kind *kind,
                              const uint8_t **inner, size_t *inner_len) {
    uint64_t v; *stream_id = 0; *kind = MUSE_FRAME_EMPTY;
    *inner = NULL; *inner_len = 0;
    int r = muse_proto_get_varint(data, len, 1, &v);
    if (r < 0) return MUSE_ERR;
        if (r) *stream_id = (int64_t)v;
    static const muse_frame_kind kinds[4] = {
        MUSE_FRAME_REQUEST, MUSE_FRAME_RESPONSE,
        MUSE_FRAME_BODY_CHUNK, MUSE_FRAME_RESET};
    for (int f = 2; f <= 5; f++) {
        r = muse_proto_get_bytes(data, len, f, inner, inner_len);
        if (r < 0) return MUSE_ERR;
        if (r) { *kind = kinds[f - 2]; return MUSE_OK; }
    }
    return MUSE_OK;
}

/* ------------------------------------------------ control stream */
int muse_encode_control_message(const char *json, uint8_t *out, size_t out_cap) {
    size_t len = strlen(json);
    if (out_cap < 4 + len) return MUSE_ERR_SPACE;
    out[0] = len; out[1] = len >> 8; out[2] = len >> 16; out[3] = len >> 24;
    memcpy(out + 4, json, len);
    return 4 + (int)len;
}
int muse_decode_control_message(const uint8_t *buf, size_t len,
                                const uint8_t **json_out, size_t *json_len) {
    if (len < 4) return 0;
    uint32_t mlen = buf[0] | (buf[1] << 8) | ((uint32_t)buf[2] << 16) |
                    ((uint32_t)buf[3] << 24);
    if (len < 4u + mlen) return 0;
    *json_out = buf + 4; *json_len = mlen;
    return 4 + (int)mlen;
}
int muse_link_register_json(char *out, size_t out_cap, const char *request_id,
                            const char *node_id, const char *display_name,
                            const char *version, const char *commands_json) {
    int r = snprintf(out, out_cap,
        "{\"type\":\"req\",\"id\":\"%s\",\"method\":\"link.register\","
        "\"params\":{\"node_id\":\"%s\",\"display_name\":\"%s\","
        "\"platform\":\"linux\",\"version\":\"%s\","
        "\"device_family\":\"gadget\",\"model_id\":\"muse-gadget-vita\","
        "\"metadata\":{\"model_name\":\"PS Vita gadget\"},"
        "\"is_wakeup_supported\":false,\"commands_v2\":%s}}",
        request_id, node_id, display_name, version, commands_json);
    if (r < 0 || (size_t)r >= out_cap) return MUSE_ERR_SPACE;
    return r;
}

/* ------------------------------------------------ token proof */
void muse_token_proof(const char *access_token, const char *node_id,
                      const uint8_t client_nonce[16],
                      const uint8_t device_nonce[16],
                      uint8_t k_out[32], uint8_t device_mac[32],
                      uint8_t client_mac[32]) {
    static const char salt[] = "mg token proof v1";
    muse_hkdf_sha256((const uint8_t*)salt, sizeof(salt) - 1,
                     (const uint8_t*)access_token, strlen(access_token),
                     (const uint8_t*)node_id, strlen(node_id), k_out, 32);
    uint8_t buf[32]; memcpy(buf, client_nonce, 16); memcpy(buf + 16, device_nonce, 16);
    static const char dlabel[] = "mg token proof v1 device";
    static const char clabel[] = "mg token proof v1 client";
    muse_hmac_sha256_2(k_out, 32, (const uint8_t*)dlabel, sizeof(dlabel) - 1,
                       buf, 32, device_mac);
    muse_hmac_sha256_2(k_out, 32, (const uint8_t*)clabel, sizeof(clabel) - 1,
                       buf, 32, client_mac);
}
