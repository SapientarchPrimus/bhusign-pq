#include "hss.h"

#include "lms.h"
#include "util.h"

int hss_verify(const uint8_t *pub, size_t publen, const uint8_t *msg, size_t mlen,
               const uint8_t *sig, size_t siglen) {
    if (publen < 4 + LMS_PUB_LEN) {
        return -1;
    }
    uint32_t L = get_u32(pub);
    if (L < 1) {
        return -1;
    }
    if (siglen < 4) {
        return -1;
    }
    uint32_t nspk = get_u32(sig);
    if (nspk + 1 != L) {
        return -1;
    }
    const uint8_t *key = pub + 4;
    size_t off = 4;
    for (uint32_t i = 0; i < nspk; i++) {
        lms_params P;
        lmots_params O;
        size_t l;
        if (lms_read_header(sig + off, siglen - off, &P, &O, &l)) {
            return -1;
        }
        const uint8_t *lms_sig = sig + off;
        off += l;
        if (siglen - off < LMS_PUB_LEN) {
            return -1;
        }
        const uint8_t *child = sig + off;
        off += LMS_PUB_LEN;
        if (lms_verify(key, LMS_PUB_LEN, child, LMS_PUB_LEN, lms_sig, l)) {
            return -1;
        }
        key = child;
    }
    return lms_verify(key, LMS_PUB_LEN, msg, mlen, sig + off, siglen - off);
}
