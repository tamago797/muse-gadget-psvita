/* Muse Gadget wire protocol: Noise_XX_25519_AESGCM_SHA256 handshake,
 * chunk framing, service envelope, control-stream codec, link.register
 * assembly, token proof. Mirrors phase3/spike/muse_noise.py behaviour
 * byte-for-byte (verified by tests/ against spike-generated vectors).
 * Platform-independent: no sockets, no file I/O, caller supplies
 * randomness (private keys) and buffers.
 */
#ifndef MUSE_PROTO_H
#define MUSE_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_OK 0
#define MUSE_ERR (-1)
#define MUSE_ERR_SPACE (-2)

#define MUSE_SERVICE_DAEMON 0
#define MUSE_SERVICE_GADGET 6
#define MUSE_MAX_CHUNK_PAYLOAD 65489

/* ------------------------------------------------ CipherState */
typedef struct {
    uint8_t key[32];
    int has_key;
    uint64_t nonce;
} muse_cipher_state;

void muse_cipher_init(muse_cipher_state *cs, const uint8_t key[32]);
void muse_cipher_init_empty(muse_cipher_state *cs);
/* out needs len+16 when keyed, len when empty. Returns bytes written. */
size_t muse_cipher_encrypt(muse_cipher_state *cs, const uint8_t *ad,
                           size_t adlen, const uint8_t *pt, size_t len,
                           uint8_t *out);
/* Returns plaintext length or MUSE_ERR on tag mismatch. */
int muse_cipher_decrypt(muse_cipher_state *cs, const uint8_t *ad,
                        size_t adlen, const uint8_t *ct, size_t len,
                        uint8_t *out);

/* ------------------------------------------------ Noise XX */
typedef struct {
    uint8_t h[32], ck[32];
    muse_cipher_state cipher;
    uint8_t s_priv[32], s_pub[32], e_priv[32], e_pub[32];
    uint8_t re_pub[32], rs_pub[32];
    int initiator;
} muse_noise_xx;

/* private keys: 32 random bytes each, supplied by caller. */
int muse_noise_initiator_init(muse_noise_xx *n, const uint8_t s_priv[32],
                              const uint8_t e_priv[32]);
int muse_noise_responder_init(muse_noise_xx *n, const uint8_t s_priv[32],
                              const uint8_t e_priv[32]);
/* payload may be NULL/0 (protocol uses empty payloads). out buffers:
 * msg1 32+len, msg2 96+len, msg3 64+len. Return bytes or MUSE_ERR. */
int muse_noise_write_msg1(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out);
int muse_noise_read_msg1(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out);
int muse_noise_write_msg2(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out);
int muse_noise_read_msg2(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out);
int muse_noise_write_msg3(muse_noise_xx *n, const uint8_t *payload,
                          size_t len, uint8_t *out);
int muse_noise_read_msg3(muse_noise_xx *n, const uint8_t *msg, size_t len,
                         uint8_t *payload_out);
void muse_noise_split(muse_noise_xx *n, muse_cipher_state *send,
                      muse_cipher_state *recv);

/* ------------------------------------------------ chunk framing */
/* Encode one chunk frame. Returns bytes or MUSE_ERR_SPACE. */
int muse_encode_noise_frame(int64_t chunk_id, uint32_t chunk_index,
                            uint32_t total_chunks, const uint8_t *payload,
                            size_t payload_len, uint8_t *out, size_t out_cap);
int muse_decode_noise_frame(const uint8_t *frame, size_t len,
                            int64_t *chunk_id, uint32_t *chunk_index,
                            uint32_t *total_chunks,
                            const uint8_t **payload, size_t *payload_len);

/* ------------------------------------------------ service envelope */
typedef struct { const char *key; const char *value; } muse_header;

int muse_encode_app_request(const char *verb, const char *path,
                            const muse_header *headers, size_t nheaders,
                            const uint8_t *body, size_t body_len,
                            int end_body, uint8_t *out, size_t out_cap);
int muse_encode_service_frame_request(int64_t stream_id,
                                      const uint8_t *app_request, size_t len,
                                      uint8_t *out, size_t out_cap);
int muse_encode_service_frame_body_chunk(int64_t stream_id,
                                         const uint8_t *data, size_t len,
                                         int end_body,
                                         uint8_t *out, size_t out_cap);
int muse_encode_service_request(int service, const uint8_t *payload,
                                size_t len, uint8_t *out, size_t out_cap);
/* Decode helpers: pointers reference the input buffer. */
int muse_decode_service_response(const uint8_t *data, size_t len,
                                 const uint8_t **frame, size_t *frame_len);
typedef enum {
    MUSE_FRAME_EMPTY = 0, MUSE_FRAME_REQUEST, MUSE_FRAME_RESPONSE,
    MUSE_FRAME_BODY_CHUNK, MUSE_FRAME_RESET
} muse_frame_kind;
int muse_decode_service_frame(const uint8_t *data, size_t len,
                              int64_t *stream_id, muse_frame_kind *kind,
                              const uint8_t **inner, size_t *inner_len);
/* Extract a length-delimited field (e.g. verb=1/path=2 of app request,
 * data=1 of body chunk). Returns 1 found, 0 absent, MUSE_ERR malformed. */
int muse_proto_get_bytes(const uint8_t *data, size_t len, int field,
                         const uint8_t **out, size_t *out_len);
int muse_proto_get_varint(const uint8_t *data, size_t len, int field,
                          uint64_t *out);

/* ------------------------------------------------ control stream */
/* u32 LE length prefix + compact JSON. Caller provides JSON text. */
int muse_encode_control_message(const char *json, uint8_t *out, size_t out_cap);
/* Parse one message from buf: returns bytes consumed, 0 if incomplete
 * (keepalive length-0 messages are consumed and reported len 0),
 * MUSE_ERR if malformed. json_out points into buf. */
int muse_decode_control_message(const uint8_t *buf, size_t len,
                                const uint8_t **json_out, size_t *json_len);

/* Assemble link.register JSON (compact, same field order as spike).
 * commands_json is a raw JSON object text, e.g. {"device.status":{}}.
 * Returns length written (excluding NUL) or MUSE_ERR_SPACE. */
int muse_link_register_json(char *out, size_t out_cap, const char *request_id,
                            const char *node_id, const char *display_name,
                            const char *version, const char *commands_json);

/* ------------------------------------------------ token proof */
void muse_token_proof(const char *access_token, const char *node_id,
                      const uint8_t client_nonce[16],
                      const uint8_t device_nonce[16],
                      uint8_t k_out[32], uint8_t device_mac[32],
                      uint8_t client_mac[32]);

#ifdef __cplusplus
}
#endif
#endif
