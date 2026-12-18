/* Muse Gadget protocol primitives: SHA-256, HMAC, HKDF, AES-256-GCM,
 * X25519. Portable C99, no platform dependencies, same source on host
 * (tests) and PS Vita.
 *
 * Why not mbedtls here: the host test environment has libmbedcrypto
 * but no headers, and milestone 1 wants host and Vita running identical
 * protocol logic. TLS (next milestone) will bring mbedtls in for the
 * transport; these primitives can migrate then. Implementations are
 * straightforward textbook versions verified against RFC/NIST vectors
 * and the Python spike; they are NOT audited and AES is table-based
 * (not constant-time). Do not reuse for other purposes.
 */
#ifndef MUSE_CRYPTO_H
#define MUSE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 */
typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t buflen;
} muse_sha256_ctx;

void muse_sha256_init(muse_sha256_ctx *ctx);
void muse_sha256_update(muse_sha256_ctx *ctx, const uint8_t *data, size_t len);
void muse_sha256_final(muse_sha256_ctx *ctx, uint8_t out[32]);
void muse_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* HMAC-SHA256 (key any length) */
void muse_hmac_sha256(const uint8_t *key, size_t keylen,
                      const uint8_t *data, size_t datalen, uint8_t out[32]);
/* HMAC over two concatenated parts (avoids temp buffers in Noise HKDF) */
void muse_hmac_sha256_2(const uint8_t *key, size_t keylen,
                        const uint8_t *d1, size_t l1,
                        const uint8_t *d2, size_t l2, uint8_t out[32]);

/* RFC 5869 HKDF-SHA256 */
void muse_hkdf_sha256(const uint8_t *salt, size_t saltlen,
                      const uint8_t *ikm, size_t ikmlen,
                      const uint8_t *info, size_t infolen,
                      uint8_t *out, size_t outlen);

/* AES-256-GCM. Encrypt writes ct||tag (len+16 bytes); decrypt verifies
 * tag, returns 0 on success, -1 on tag mismatch/short input. */
void muse_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aadlen,
                             const uint8_t *pt, size_t len, uint8_t *out);
int muse_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aadlen,
                            const uint8_t *ct_tag, size_t len, uint8_t *out);

/* X25519 (RFC 7748). Returns 0 on success, -1 on all-zero output
 * (low-order point). Scalar is clamped internally per RFC. */
int muse_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);
int muse_x25519_base(uint8_t out[32], const uint8_t scalar[32]);

#ifdef __cplusplus
}
#endif
#endif
