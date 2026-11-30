#include "attack.h"

#include <stdlib.h>
#include <string.h>

#include "hss.h"
#include "lmots.h"
#include "lms.h"
#include "sha256.h"
#include "util.h"

typedef struct {
    const uint8_t *cert;
    size_t certlen;
    const uint8_t *bpub;
    const uint8_t *bsig;
    size_t bsiglen;
    lmots_params O;
    uint32_t q;
    const uint8_t *I;
    const uint8_t *C;
} two_level;

static int parse_two_level(const uint8_t *sig, size_t len, two_level *p) {
    if (len < 4 || get_u32(sig) != 1) {
        return -1;
    }
    lms_params tp;
    lmots_params to;
    size_t cl;
    if (lms_read_header(sig + 4, len - 4, &tp, &to, &cl)) {
        return -1;
    }
    p->cert = sig + 4;
    p->certlen = cl;
    size_t off = 4 + cl;
    if (len - off < LMS_PUB_LEN) {
        return -1;
    }
    p->bpub = sig + off;
    off += LMS_PUB_LEN;
    lms_params bp;
    size_t bl;
    if (lms_read_header(sig + off, len - off, &bp, &p->O, &bl) || bl != len - off) {
        return -1;
    }
    p->bsig = sig + off;
    p->bsiglen = bl;
    p->q = get_u32(p->bsig);
    p->I = p->bpub + 8;
    p->C = p->bsig + 8;
    return 0;
}

static const uint8_t *ots_y(const two_level *p, int i) {
    return p->bsig + 8 + LMN + (size_t)i * LMN;
}

int hss_leaf_identity(const uint8_t *sig, size_t siglen, uint8_t I[16], uint32_t *q) {
    two_level p;
    if (parse_two_level(sig, siglen, &p)) {
        return -1;
    }
    memcpy(I, p.I, 16);
    *q = p.q;
    return 0;
}

typedef struct {
    uint8_t key[32];
    uint64_t ctr;
} prng;

static void prng_init(prng *r) {
    random_bytes(r->key, 32);
    r->ctr = 0;
}

static void prng_block(prng *r, uint8_t out[32]) {
    uint8_t buf[40];
    memcpy(buf, r->key, 32);
    for (int i = 0; i < 8; i++) {
        buf[32 + i] = (uint8_t)(r->ctr >> (56 - 8 * i));
    }
    r->ctr++;
    sha256_digest(buf, sizeof buf, out);
}

int attack_forge(const observed *obs, int k, const uint8_t *fmsg, size_t fmlen,
                 uint64_t max_trials, uint8_t **out, size_t *outlen, uint64_t *trials) {
    if (k < 2) {
        return -1;
    }
    two_level S[64];
    if (k > 64) {
        return -1;
    }
    for (int s = 0; s < k; s++) {
        if (parse_two_level(obs[s].sig, obs[s].siglen, &S[s])) {
            return -1;
        }
        if (S[s].q != S[0].q || memcmp(S[s].I, S[0].I, 16) != 0 || S[s].O.type != S[0].O.type ||
            memcmp(S[s].bpub, S[0].bpub, LMS_PUB_LEN) != 0) {
            return -1;
        }
    }
    const lmots_params *O = &S[0].O;
    const uint8_t *I = S[0].I;

    uint8_t dobs[64][LMOTS_MAX_P];
    for (int s = 0; s < k; s++) {
        lmots_digits_from(I, S[0].q, O, S[s].C, obs[s].msg, obs[s].mlen, dobs[s]);
    }
    uint8_t m[LMOTS_MAX_P];
    int who[LMOTS_MAX_P];
    for (int i = 0; i < O->p; i++) {
        m[i] = 0xff;
        who[i] = 0;
        for (int s = 0; s < k; s++) {
            if (dobs[s][i] < m[i]) {
                m[i] = dobs[s][i];
                who[i] = s;
            }
        }
    }

    prng r;
    prng_init(&r);
    uint8_t Cf[LMN];
    uint8_t dF[LMOTS_MAX_P];
    uint64_t t;
    int found = 0;
    for (t = 1; t <= max_trials; t++) {
        prng_block(&r, Cf);
        lmots_digits_from(I, S[0].q, O, Cf, fmsg, fmlen, dF);
        int ok = 1;
        for (int i = 0; i < O->p; i++) {
            if (dF[i] < m[i]) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            found = 1;
            break;
        }
    }
    *trials = t > max_trials ? max_trials : t;
    if (!found) {
        return 1;
    }

    size_t ots_len = lmots_sig_len(O);
    uint8_t *bsig = malloc(S[0].bsiglen);
    uint8_t *ots = malloc(ots_len);
    if (!bsig || !ots) {
        free(bsig);
        free(ots);
        return -1;
    }
    memcpy(bsig, S[0].bsig, S[0].bsiglen);
    put_u32(ots, O->type);
    memcpy(ots + 4, Cf, LMN);
    for (int i = 0; i < O->p; i++) {
        uint8_t tmp[LMN];
        memcpy(tmp, ots_y(&S[who[i]], i), LMN);
        for (int j = m[i]; j < dF[i]; j++) {
            lmots_chain(I, S[0].q, (uint16_t)i, (uint8_t)j, tmp, tmp);
        }
        memcpy(ots + 4 + LMN + (size_t)i * LMN, tmp, LMN);
    }
    memcpy(bsig + 4, ots, ots_len);

    size_t total = 4 + S[0].certlen + LMS_PUB_LEN + S[0].bsiglen;
    uint8_t *sig = malloc(total);
    if (!sig) {
        free(bsig);
        free(ots);
        return -1;
    }
    put_u32(sig, 1);
    memcpy(sig + 4, S[0].cert, S[0].certlen);
    memcpy(sig + 4 + S[0].certlen, S[0].bpub, LMS_PUB_LEN);
    memcpy(sig + 4 + S[0].certlen + LMS_PUB_LEN, bsig, S[0].bsiglen);
    free(bsig);
    free(ots);
    *out = sig;
    *outlen = total;
    return 0;
}

int experiment_forgery(int w_bits, int reuses, uint64_t cap, uint64_t *trials) {
    lmots_params O;
    if (w_bits == 4) {
        lmots_params_get(3, &O);
    } else if (w_bits == 8) {
        lmots_params_get(4, &O);
    } else {
        return -1;
    }
    uint8_t I[16];
    random_bytes(I, 16);
    uint32_t q = 0;

    uint8_t mins[LMOTS_MAX_P];
    memset(mins, 0xff, sizeof mins);
    for (int r = 0; r < reuses; r++) {
        uint8_t C[LMN];
        uint8_t d[LMOTS_MAX_P];
        uint8_t msg[32];
        random_bytes(C, LMN);
        random_bytes(msg, sizeof msg);
        lmots_digits_from(I, q, &O, C, msg, sizeof msg, d);
        for (int i = 0; i < O.p; i++) {
            if (d[i] < mins[i]) {
                mins[i] = d[i];
            }
        }
    }

    prng r;
    prng_init(&r);
    const uint8_t fmsg[] = "owner=Mallory";
    uint8_t Cf[LMN];
    uint8_t dF[LMOTS_MAX_P];
    uint64_t t;
    int found = 0;
    for (t = 1; t <= cap; t++) {
        prng_block(&r, Cf);
        lmots_digits_from(I, q, &O, Cf, fmsg, sizeof fmsg - 1, dF);
        int ok = 1;
        for (int i = 0; i < O.p; i++) {
            if (dF[i] < mins[i]) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            found = 1;
            break;
        }
    }
    *trials = found ? t : 0;
    return found ? 0 : 1;
}
