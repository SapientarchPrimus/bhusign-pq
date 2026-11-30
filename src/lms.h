#ifndef LMS_H
#define LMS_H

#include <stddef.h>
#include <stdint.h>

#include "lmots.h"

#define LMS_PUB_LEN (8 + 16 + LMN)

typedef struct {
    uint32_t type;
    int h;
} lms_params;

typedef struct {
    lms_params P;
    lmots_params O;
    uint8_t I[16];
    uint8_t seed[LMN];
} lms_key;

int lms_params_get(uint32_t type, lms_params *P);
size_t lms_tree_bytes(const lms_params *P);
size_t lms_sig_len(const lms_params *P, const lmots_params *O);
int lms_build_tree(const lms_key *k, uint8_t *T);
void lms_pub_from_tree(const lms_key *k, const uint8_t *T, uint8_t pub[LMS_PUB_LEN]);
int lms_sign(const lms_key *k, const uint8_t *T, uint32_t q, const uint8_t C[LMN],
             const uint8_t *msg, size_t mlen, uint8_t *sig);
int lms_read_header(const uint8_t *sig, size_t avail, lms_params *P, lmots_params *O, size_t *len);
int lms_verify(const uint8_t *pub, size_t publen, const uint8_t *msg, size_t mlen,
               const uint8_t *sig, size_t siglen);

#endif
