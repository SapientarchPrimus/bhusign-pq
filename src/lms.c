#include "lms.h"

#include <string.h>

#include "sha256.h"
#include "util.h"

static const uint8_t D_LEAF[2] = {0x82, 0x82};
static const uint8_t D_INTR[2] = {0x83, 0x83};

int lms_params_get(uint32_t type, lms_params *P) {
    switch (type) {
    case 5: P->h = 5; break;
    case 6: P->h = 10; break;
    case 7: P->h = 15; break;
    case 8: P->h = 20; break;
    case 9: P->h = 25; break;
    default: return -1;
    }
    P->type = type;
    return 0;
}

size_t lms_tree_bytes(const lms_params *P) {
    return ((size_t)2 << P->h) * LMN;
}

size_t lms_sig_len(const lms_params *P, const lmots_params *O) {
    return 8 + lmots_sig_len(O) + (size_t)P->h * LMN;
}

int lms_build_tree(const lms_key *k, uint8_t *T) {
    uint32_t leaves = 1u << k->P.h;
    uint8_t x[LMOTS_MAX_P][LMN];
    for (uint32_t r = leaves; r < 2 * leaves; r++) {
        uint32_t q = r - leaves;
        uint8_t K[LMN];
        lmots_derive_x(k->I, q, k->seed, &k->O, x);
        lmots_pub_from_x(k->I, q, &k->O, x, K);
        uint8_t buf[16 + 4 + 2 + LMN];
        memcpy(buf, k->I, 16);
        put_u32(buf + 16, r);
        memcpy(buf + 20, D_LEAF, 2);
        memcpy(buf + 22, K, LMN);
        sha256_digest(buf, 22 + LMN, T + (size_t)r * LMN);
    }
    for (uint32_t r = leaves; r-- > 1;) {
        uint8_t buf[16 + 4 + 2 + 2 * LMN];
        memcpy(buf, k->I, 16);
        put_u32(buf + 16, r);
        memcpy(buf + 20, D_INTR, 2);
        memcpy(buf + 22, T + (size_t)(2 * r) * LMN, LMN);
        memcpy(buf + 22 + LMN, T + (size_t)(2 * r + 1) * LMN, LMN);
        sha256_digest(buf, 22 + 2 * LMN, T + (size_t)r * LMN);
    }
    return 0;
}

void lms_pub_from_tree(const lms_key *k, const uint8_t *T, uint8_t pub[LMS_PUB_LEN]) {
    put_u32(pub, k->P.type);
    put_u32(pub + 4, k->O.type);
    memcpy(pub + 8, k->I, 16);
    memcpy(pub + 24, T + LMN, LMN);
}

int lms_sign(const lms_key *k, const uint8_t *T, uint32_t q, const uint8_t C[LMN],
             const uint8_t *msg, size_t mlen, uint8_t *sig) {
    uint32_t leaves = 1u << k->P.h;
    if (q >= leaves) {
        return -1;
    }
    uint8_t x[LMOTS_MAX_P][LMN];
    lmots_derive_x(k->I, q, k->seed, &k->O, x);
    size_t ots_len = lmots_sig_len(&k->O);
    put_u32(sig, q);
    lmots_sign(k->I, q, &k->O, x, C, msg, mlen, sig + 4);
    put_u32(sig + 4 + ots_len, k->P.type);
    uint8_t *p = sig + 8 + ots_len;
    uint32_t r = leaves + q;
    for (int lvl = 0; lvl < k->P.h; lvl++) {
        memcpy(p, T + (size_t)(r ^ 1) * LMN, LMN);
        p += LMN;
        r >>= 1;
    }
    return 0;
}

int lms_read_header(const uint8_t *sig, size_t avail, lms_params *P, lmots_params *O, size_t *len) {
    if (avail < 8) {
        return -1;
    }
    if (lmots_params_get(get_u32(sig + 4), O)) {
        return -1;
    }
    size_t ots = lmots_sig_len(O);
    if (avail < 8 + ots) {
        return -1;
    }
    if (lms_params_get(get_u32(sig + 4 + ots), P)) {
        return -1;
    }
    size_t total = 8 + ots + (size_t)P->h * LMN;
    if (avail < total) {
        return -1;
    }
    *len = total;
    return 0;
}

int lms_verify(const uint8_t *pub, size_t publen, const uint8_t *msg, size_t mlen,
               const uint8_t *sig, size_t siglen) {
    if (publen != LMS_PUB_LEN) {
        return -1;
    }
    lms_params P;
    lmots_params O;
    if (lms_params_get(get_u32(pub), &P) || lmots_params_get(get_u32(pub + 4), &O)) {
        return -1;
    }
    lms_params sigP;
    lmots_params sigO;
    size_t total;
    if (lms_read_header(sig, siglen, &sigP, &sigO, &total) || total != siglen) {
        return -1;
    }
    if (sigP.type != P.type || sigO.type != O.type) {
        return -1;
    }
    uint32_t q = get_u32(sig);
    if (q >= (1u << P.h)) {
        return -1;
    }
    const uint8_t *I = pub + 8;
    uint8_t Kc[LMN];
    lmots_candidate_pub(I, q, &O, sig + 4, msg, mlen, Kc);
    uint8_t node[LMN];
    uint32_t r = (1u << P.h) + q;
    uint8_t buf[16 + 4 + 2 + 2 * LMN];
    memcpy(buf, I, 16);
    put_u32(buf + 16, r);
    memcpy(buf + 20, D_LEAF, 2);
    memcpy(buf + 22, Kc, LMN);
    sha256_digest(buf, 22 + LMN, node);
    const uint8_t *path = sig + 8 + lmots_sig_len(&O);
    for (int lvl = 0; lvl < P.h; lvl++) {
        memcpy(buf, I, 16);
        put_u32(buf + 16, r >> 1);
        memcpy(buf + 20, D_INTR, 2);
        if (r & 1) {
            memcpy(buf + 22, path, LMN);
            memcpy(buf + 22 + LMN, node, LMN);
        } else {
            memcpy(buf + 22, node, LMN);
            memcpy(buf + 22 + LMN, path, LMN);
        }
        sha256_digest(buf, 22 + 2 * LMN, node);
        path += LMN;
        r >>= 1;
    }
    return memcmp(node, pub + 24, LMN) == 0 ? 0 : -1;
}
