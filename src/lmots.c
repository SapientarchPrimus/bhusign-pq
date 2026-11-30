#include "lmots.h"

#include <string.h>

#include "sha256.h"
#include "util.h"

static const uint8_t D_PBLC[2] = {0x80, 0x80};
static const uint8_t D_MESG[2] = {0x81, 0x81};

int lmots_params_get(uint32_t type, lmots_params *P) {
    switch (type) {
    case 1: P->w = 1; P->p = 265; P->ls = 7; break;
    case 2: P->w = 2; P->p = 133; P->ls = 6; break;
    case 3: P->w = 4; P->p = 67; P->ls = 4; break;
    case 4: P->w = 8; P->p = 34; P->ls = 0; break;
    default: return -1;
    }
    P->type = type;
    return 0;
}

size_t lmots_sig_len(const lmots_params *P) {
    return 4 + LMN + (size_t)LMN * (size_t)P->p;
}

static unsigned coef(const uint8_t *S, int i, int w) {
    int per = 8 / w;
    int shift = 8 - (w * (i % per) + w);
    return ((1u << w) - 1u) & ((unsigned)S[(i * w) >> 3] >> shift);
}

static uint16_t checksum(const uint8_t *Q, const lmots_params *P) {
    int digits = (LMN * 8) / P->w;
    uint32_t sum = 0;
    for (int i = 0; i < digits; i++) {
        sum += coef(Q, i, P->w);
    }
    uint32_t v = ((1u << P->w) - 1u) * (uint32_t)digits - sum;
    return (uint16_t)(v << P->ls);
}

static void message_digest(const uint8_t I[16], uint32_t q, const uint8_t C[LMN],
                           const uint8_t *msg, size_t mlen, const lmots_params *P,
                           uint8_t Qa[LMN + 2]) {
    uint8_t b[4];
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, I, 16);
    put_u32(b, q);
    sha256_update(&c, b, 4);
    sha256_update(&c, D_MESG, 2);
    sha256_update(&c, C, LMN);
    sha256_update(&c, msg, mlen);
    sha256_final(&c, Qa);
    put_u16(Qa + LMN, checksum(Qa, P));
}

static void digits_of(const lmots_params *P, const uint8_t Qa[LMN + 2], uint8_t d[LMOTS_MAX_P]) {
    for (int i = 0; i < P->p; i++) {
        d[i] = (uint8_t)coef(Qa, i, P->w);
    }
}

void lmots_chain(const uint8_t I[16], uint32_t q, uint16_t i, uint8_t j,
                 const uint8_t in[LMN], uint8_t out[LMN]) {
    uint8_t buf[16 + 4 + 2 + 1 + LMN];
    memcpy(buf, I, 16);
    put_u32(buf + 16, q);
    put_u16(buf + 20, i);
    buf[22] = j;
    memcpy(buf + 23, in, LMN);
    sha256_digest(buf, 23 + LMN, out);
}

void lmots_derive_x(const uint8_t I[16], uint32_t q, const uint8_t seed[LMN],
                    const lmots_params *P, uint8_t x[][LMN]) {
    for (int i = 0; i < P->p; i++) {
        uint8_t buf[16 + 4 + 2 + 1 + LMN];
        memcpy(buf, I, 16);
        put_u32(buf + 16, q);
        put_u16(buf + 20, (uint16_t)i);
        buf[22] = 0xff;
        memcpy(buf + 23, seed, LMN);
        sha256_digest(buf, 23 + LMN, x[i]);
    }
}

void lmots_pub_from_x(const uint8_t I[16], uint32_t q, const lmots_params *P,
                      uint8_t x[][LMN], uint8_t K[LMN]) {
    uint8_t b[4];
    int top = (1 << P->w) - 1;
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, I, 16);
    put_u32(b, q);
    sha256_update(&c, b, 4);
    sha256_update(&c, D_PBLC, 2);
    for (int i = 0; i < P->p; i++) {
        uint8_t tmp[LMN];
        memcpy(tmp, x[i], LMN);
        for (int j = 0; j < top; j++) {
            lmots_chain(I, q, (uint16_t)i, (uint8_t)j, tmp, tmp);
        }
        sha256_update(&c, tmp, LMN);
    }
    sha256_final(&c, K);
}

void lmots_digits_from(const uint8_t I[16], uint32_t q, const lmots_params *P,
                       const uint8_t C[LMN], const uint8_t *msg, size_t mlen,
                       uint8_t d[LMOTS_MAX_P]) {
    uint8_t Qa[LMN + 2];
    message_digest(I, q, C, msg, mlen, P, Qa);
    digits_of(P, Qa, d);
}

int lmots_sign(const uint8_t I[16], uint32_t q, const lmots_params *P,
               uint8_t x[][LMN], const uint8_t C[LMN], const uint8_t *msg,
               size_t mlen, uint8_t *sig) {
    uint8_t d[LMOTS_MAX_P];
    lmots_digits_from(I, q, P, C, msg, mlen, d);
    put_u32(sig, P->type);
    memcpy(sig + 4, C, LMN);
    for (int i = 0; i < P->p; i++) {
        uint8_t tmp[LMN];
        memcpy(tmp, x[i], LMN);
        for (int j = 0; j < d[i]; j++) {
            lmots_chain(I, q, (uint16_t)i, (uint8_t)j, tmp, tmp);
        }
        memcpy(sig + 4 + LMN + (size_t)i * LMN, tmp, LMN);
    }
    return 0;
}

int lmots_candidate_pub(const uint8_t I[16], uint32_t q, const lmots_params *P,
                        const uint8_t *sig, const uint8_t *msg, size_t mlen,
                        uint8_t K[LMN]) {
    uint8_t d[LMOTS_MAX_P];
    const uint8_t *C = sig + 4;
    lmots_digits_from(I, q, P, C, msg, mlen, d);
    int top = (1 << P->w) - 1;
    uint8_t b[4];
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, I, 16);
    put_u32(b, q);
    sha256_update(&c, b, 4);
    sha256_update(&c, D_PBLC, 2);
    for (int i = 0; i < P->p; i++) {
        uint8_t tmp[LMN];
        memcpy(tmp, sig + 4 + LMN + (size_t)i * LMN, LMN);
        for (int j = d[i]; j < top; j++) {
            lmots_chain(I, q, (uint16_t)i, (uint8_t)j, tmp, tmp);
        }
        sha256_update(&c, tmp, LMN);
    }
    sha256_final(&c, K);
    return 0;
}
