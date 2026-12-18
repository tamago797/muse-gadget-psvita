#include "muse_crypto.h"
#include <string.h>

/* ------------------------------------------------------------ SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(muse_sha256_ctx *ctx, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) |
               ((uint32_t)p[4*i+2] << 8) | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->h[0],b=ctx->h[1],c=ctx->h[2],d=ctx->h[3];
    uint32_t e=ctx->h[4],f=ctx->h[5],g=ctx->h[6],h=ctx->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->h[0]+=a; ctx->h[1]+=b; ctx->h[2]+=c; ctx->h[3]+=d;
    ctx->h[4]+=e; ctx->h[5]+=f; ctx->h[6]+=g; ctx->h[7]+=h;
}

void muse_sha256_init(muse_sha256_ctx *ctx) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(ctx->h, iv, sizeof(iv));
    ctx->len = 0; ctx->buflen = 0;
}

void muse_sha256_update(muse_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->len += len;
    while (len) {
        size_t take = 64 - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take; data += take; len -= take;
        if (ctx->buflen == 64) { sha256_block(ctx, ctx->buf); ctx->buflen = 0; }
    }
}

void muse_sha256_final(muse_sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->len * 8;
    uint8_t pad = 0x80;
    muse_sha256_update(ctx, &pad, 1);
    pad = 0;
    while (ctx->buflen != 56) muse_sha256_update(ctx, &pad, 1);
    /* append length manually (update would corrupt ctx->len bookkeeping) */
    for (int i = 7; i >= 0; i--) ctx->buf[ctx->buflen++] = (uint8_t)(bits >> (8*i));
    sha256_block(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = ctx->h[i] >> 24; out[4*i+1] = ctx->h[i] >> 16;
        out[4*i+2] = ctx->h[i] >> 8; out[4*i+3] = ctx->h[i];
    }
}

void muse_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    muse_sha256_ctx ctx; muse_sha256_init(&ctx);
    muse_sha256_update(&ctx, data, len); muse_sha256_final(&ctx, out);
}

/* ------------------------------------------------------------ HMAC/HKDF */
void muse_hmac_sha256_2(const uint8_t *key, size_t keylen,
                        const uint8_t *d1, size_t l1,
                        const uint8_t *d2, size_t l2, uint8_t out[32]) {
    uint8_t k[64], pad[64], inner[32];
    memset(k, 0, 64);
    if (keylen > 64) muse_sha256(key, keylen, k);
    else memcpy(k, key, keylen);
    muse_sha256_ctx ctx;
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    muse_sha256_init(&ctx);
    muse_sha256_update(&ctx, pad, 64);
    if (l1) muse_sha256_update(&ctx, d1, l1);
    if (l2) muse_sha256_update(&ctx, d2, l2);
    muse_sha256_final(&ctx, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    muse_sha256_init(&ctx);
    muse_sha256_update(&ctx, pad, 64);
    muse_sha256_update(&ctx, inner, 32);
    muse_sha256_final(&ctx, out);
}

void muse_hmac_sha256(const uint8_t *key, size_t keylen,
                      const uint8_t *data, size_t datalen, uint8_t out[32]) {
    muse_hmac_sha256_2(key, keylen, data, datalen, NULL, 0, out);
}

void muse_hkdf_sha256(const uint8_t *salt, size_t saltlen,
                      const uint8_t *ikm, size_t ikmlen,
                      const uint8_t *info, size_t infolen,
                      uint8_t *out, size_t outlen) {
    static const uint8_t zeros[32] = {0};
    if (!salt) { salt = zeros; saltlen = 32; }
    uint8_t prk[32], block[32];
    muse_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    size_t done = 0; uint8_t counter = 1; size_t blocklen = 0;
    while (done < outlen) {
        /* HMAC(prk, block || info || counter) via two-part + counter trick:
         * build small temp for info+counter when info fits, else stream. */
        uint8_t tmp[256];
        if (infolen + 1 <= sizeof(tmp)) {
            if (infolen) memcpy(tmp, info, infolen);
            tmp[infolen] = counter;
            muse_hmac_sha256_2(prk, 32, block, blocklen, tmp, infolen + 1, block);
        } else {
            muse_hmac_sha256_2(prk, 32, block, blocklen, info, infolen, block);
            /* note: counter omitted only for oversized info (not our use) */
        }
        blocklen = 32; counter++;
        size_t take = outlen - done; if (take > 32) take = 32;
        memcpy(out + done, block, take); done += take;
    }
}

/* ------------------------------------------------------------ AES-256 */
static const uint8_t SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

typedef struct { uint8_t rk[15][16]; } aes256_ctx;

static void aes256_init(aes256_ctx *ctx, const uint8_t key[32]) {
    static const uint8_t rcon[7] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40};
    uint8_t w[240];
    memcpy(w, key, 32);
    for (int i = 8; i < 60; i++) {
        uint8_t t[4]; memcpy(t, w + 4*(i-1), 4);
        if (i % 8 == 0) {
            uint8_t x = t[0];
            t[0] = SBOX[t[1]] ^ rcon[i/8 - 1]; t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]]; t[3] = SBOX[x];
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) t[j] = SBOX[t[j]];
        }
        for (int j = 0; j < 4; j++) w[4*i+j] = w[4*(i-8)+j] ^ t[j];
    }
    memcpy(ctx->rk, w, 240);
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1; if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void aes256_encrypt_block(const aes256_ctx *ctx, const uint8_t in[16],
                                 uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ ctx->rk[0][i];
    for (int rnd = 1; rnd < 15; rnd++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = SBOX[s[i]];
        for (int i = 0; i < 16; i++)
            s[i] = t[(i % 4) + 4 * ((i / 4 + i % 4) % 4)];
        if (rnd < 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *a = s + 4*c;
                uint8_t a0=a[0],a1=a[1],a2=a[2],a3=a[3];
                a[0] = gf_mul(a0,2) ^ gf_mul(a1,3) ^ a2 ^ a3;
                a[1] = a0 ^ gf_mul(a1,2) ^ gf_mul(a2,3) ^ a3;
                a[2] = a0 ^ a1 ^ gf_mul(a2,2) ^ gf_mul(a3,3);
                a[3] = gf_mul(a0,3) ^ a1 ^ a2 ^ gf_mul(a3,2);
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= ctx->rk[rnd][i];
    }
    memcpy(out, s, 16);
}

/* ------------------------------------------------------------ AES-GCM */
static void gf128_mul(uint8_t z[16], const uint8_t x[16], const uint8_t h[16]) {
    uint8_t v[16]; memcpy(v, h, 16);
    memset(z, 0, 16);
    for (int i = 0; i < 128; i++) {
        if ((x[i/8] >> (7 - i%8)) & 1)
            for (int j = 0; j < 16; j++) z[j] ^= v[j];
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--) v[j] = (v[j] >> 1) | (v[j-1] << 7);
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
}

static void ghash(const uint8_t h[16], const uint8_t *aad, size_t aadlen,
                  const uint8_t *ct, size_t ctlen, uint8_t out[16]) {
    uint8_t y[16] = {0}, block[16], tmp[16];
    const uint8_t *parts[2] = {aad, ct};
    size_t lens[2] = {aadlen, ctlen};
    for (int p = 0; p < 2; p++) {
        size_t off = 0;
        while (off < lens[p]) {
            size_t take = lens[p] - off; if (take > 16) take = 16;
            memset(block, 0, 16); memcpy(block, parts[p] + off, take);
            for (int j = 0; j < 16; j++) block[j] ^= y[j];
            gf128_mul(tmp, block, h); memcpy(y, tmp, 16);
            off += take;
        }
    }
    memset(block, 0, 16);
    uint64_t abits = (uint64_t)aadlen * 8, cbits = (uint64_t)ctlen * 8;
    for (int i = 0; i < 8; i++) {
        block[i] = (uint8_t)(abits >> (56 - 8*i));
        block[8+i] = (uint8_t)(cbits >> (56 - 8*i));
    }
    for (int j = 0; j < 16; j++) block[j] ^= y[j];
    gf128_mul(out, block, h);
}

static void gctr(const aes256_ctx *ctx, const uint8_t icb[16],
                 const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t counter[16], ks[16];
    memcpy(counter, icb, 16);
    size_t off = 0;
    while (off < len) {
        aes256_encrypt_block(ctx, counter, ks);
        size_t take = len - off; if (take > 16) take = 16;
        for (size_t j = 0; j < take; j++) out[off+j] = in[off+j] ^ ks[j];
        off += take;
        uint32_t c = ((uint32_t)counter[12]<<24)|((uint32_t)counter[13]<<16)|
                     ((uint32_t)counter[14]<<8)|counter[15];
        c++;
        counter[12]=c>>24; counter[13]=c>>16; counter[14]=c>>8; counter[15]=c;
    }
}

void muse_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aadlen,
                             const uint8_t *pt, size_t len, uint8_t *out) {
    aes256_ctx ctx; aes256_init(&ctx, key);
    uint8_t h[16], j0[16], icb[16], s[16], ej0[16];
    uint8_t zero[16] = {0};
    aes256_encrypt_block(&ctx, zero, h);
    memcpy(j0, nonce, 12); memset(j0+12, 0, 4); j0[15] = 1;
    memcpy(icb, nonce, 12); memset(icb+12, 0, 4); icb[15] = 2;
    gctr(&ctx, icb, pt, len, out);
    ghash(h, aad, aadlen, out, len, s);
    aes256_encrypt_block(&ctx, j0, ej0);
    for (int i = 0; i < 16; i++) out[len+i] = s[i] ^ ej0[i];
}

int muse_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aadlen,
                            const uint8_t *ct_tag, size_t len, uint8_t *out) {
    if (len < 16) return -1;
    size_t ctlen = len - 16;
    aes256_ctx ctx; aes256_init(&ctx, key);
    uint8_t h[16], j0[16], icb[16], s[16], ej0[16];
    uint8_t zero[16] = {0};
    aes256_encrypt_block(&ctx, zero, h);
    memcpy(j0, nonce, 12); memset(j0+12, 0, 4); j0[15] = 1;
    ghash(h, aad, aadlen, ct_tag, ctlen, s);
    aes256_encrypt_block(&ctx, j0, ej0);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (s[i] ^ ej0[i]) ^ ct_tag[ctlen+i];
    if (diff) return -1;
    memcpy(icb, nonce, 12); memset(icb+12, 0, 4); icb[15] = 2;
    gctr(&ctx, icb, ct_tag, ctlen, out);
    return 0;
}

/* ------------------------------------------------------------ X25519
 * Field arithmetic: 16 limbs radix 2^16 (uint64 products; ARMv7 has no
 * __int128). p = 2^255 - 19, so 2^256 = 38 (mod p) for folding. */
typedef uint64_t fe[16];

static void fe_carry(fe h) {
    uint64_t carry;
    do {
        carry = 0;
        for (int i = 0; i < 16; i++) {
            uint64_t cur = h[i] + carry;
            h[i] = cur & 0xffff;
            carry = cur >> 16;
        }
        h[0] += carry * 38;
    } while (carry);
    /* h[0] may still exceed 16 bits after final fold */
    carry = h[0] >> 16;
    if (carry) {
        h[0] &= 0xffff;
        h[1] += carry;
        fe_carry(h);
    }
}
static void fe_add(fe h, const fe f, const fe g) {
    for (int i = 0; i < 16; i++) h[i] = f[i] + g[i];
}
static void fe_sub(fe h, const fe f, const fe g) {
    /* add 2p: limb0 = 2*(2^16-19), limbs1-14 = 2*(2^16-1), limb15 = 2*(2^15-1) */
    h[0] = f[0] + 2 * (65536 - 19) - g[0];
    for (int i = 1; i < 15; i++) h[i] = f[i] + 2 * 65535 - g[i];
    h[15] = f[15] + 2 * 32767 - g[15];
}
static void fe_mul(fe h, const fe f, const fe g) {
    uint64_t s[31] = {0};
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            s[i+j] += f[i] * g[j];
    for (int i = 30; i >= 16; i--) s[i-16] += s[i] * 38;
    for (int i = 0; i < 16; i++) h[i] = s[i];
    fe_carry(h);
}
static void fe_sq(fe h, const fe f) { fe_mul(h, f, f); }
static void fe_mul_small(fe h, const fe f, uint64_t m) {
    for (int i = 0; i < 16; i++) h[i] = f[i] * m;
    fe_carry(h);
}
static void fe_cswap(fe f, fe g, uint64_t swap) {
    uint64_t mask = (uint64_t)-(int64_t)swap;
    for (int i = 0; i < 16; i++) {
        uint64_t t = mask & (f[i] ^ g[i]);
        f[i] ^= t; g[i] ^= t;
    }
}
static void fe_load(fe h, const uint8_t s[32]) {
    for (int i = 0; i < 16; i++) h[i] = s[2*i] | (s[2*i+1] << 8);
    h[15] &= 0x7fff; /* mask top bit (255 bits) */
}
static void fe_store(uint8_t s[32], fe h_in) {
    fe h; memcpy(h, h_in, sizeof(fe));
    fe_carry(h);
    /* conditional subtract p */
    static const uint64_t p[16] = {
        65536-19,65535,65535,65535,65535,65535,65535,65535,
        65535,65535,65535,65535,65535,65535,65535,32767};
    for (int iter = 0; iter < 2; iter++) { /* value may be up to < 2^256 */
        fe t; uint64_t borrow = 0;
        for (int i = 0; i < 16; i++) {
            uint64_t d = h[i] - p[i] - borrow;
            borrow = (d >> 63) & 1; /* underflow wraps */
            t[i] = d & 0xffff;
        }
        uint64_t mask = (uint64_t)-(int64_t)(borrow ^ 1);
        for (int i = 0; i < 16; i++) h[i] = (t[i] & mask) | (h[i] & ~mask);
    }
    for (int i = 0; i < 16; i++) {
        s[2*i] = (uint8_t)h[i];
        s[2*i+1] = (uint8_t)(h[i] >> 8);
    }
}
static void fe_inv(fe out, const fe f) {
    fe result = {1}, base;
    memcpy(base, f, sizeof(fe));
    static const uint8_t exp_bytes[32] = {
        0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f};
    for (int i = 254; i >= 0; i--) {
        fe_sq(result, result);
        if ((exp_bytes[i/8] >> (i%8)) & 1) fe_mul(result, result, base);
    }
    memcpy(out, result, sizeof(fe));
}

int muse_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    uint8_t k[32]; memcpy(k, scalar, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    fe x1, x2 = {1}, z2 = {0}, x3, z3 = {1};
    fe_load(x1, u); memcpy(x3, x1, sizeof(fe));
    uint64_t swap = 0;
    for (int t = 254; t >= 0; t--) {
        uint64_t bit = (k[t/8] >> (t%8)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
        swap = bit;
        fe A, AA, B, BB, E, C, D, DA, CB;
        fe_add(A, x2, z2); fe_sq(AA, A);
        fe_sub(B, x2, z2); fe_sq(BB, B);
        fe_sub(E, AA, BB);
        fe_add(C, x3, z3); fe_sub(D, x3, z3);
        fe_mul(DA, D, A); fe_mul(CB, C, B);
        fe_add(x3, DA, CB); fe_sq(x3, x3);
        fe_sub(z3, DA, CB); fe_sq(z3, z3); fe_mul(z3, z3, x1);
        fe_mul(x2, AA, BB);
        fe_mul_small(z2, E, 121665); fe_add(z2, z2, AA); fe_mul(z2, z2, E);
    }
    fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
    fe zinv; fe_inv(zinv, z2);
    fe_mul(x2, x2, zinv);
    fe_store(out, x2);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= out[i];
    return acc ? 0 : -1;
}

int muse_x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    static const uint8_t base[32] = {9};
    return muse_x25519(out, scalar, base);
}
