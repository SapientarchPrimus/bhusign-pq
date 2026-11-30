#ifndef LMOTS_H
#define LMOTS_H

#include <stddef.h>
#include <stdint.h>

#define LMN 32
#define LMOTS_MAX_P 67

typedef struct {
    uint32_t type;
    int w;
    int p;
    int ls;
} lmots_params;

int lmots_params_get(uint32_t type, lmots_params *P);
size_t lmots_sig_len(const lmots_params *P);
void lmots_chain(const uint8_t I[16], uint32_t q, uint16_t i, uint8_t j,
                 const uint8_t in[LMN], uint8_t out[LMN]);
void lmots_derive_x(const uint8_t I[16], uint32_t q, const uint8_t seed[LMN],
                    const lmots_params *P, uint8_t x[][LMN]);
void lmots_pub_from_x(const uint8_t I[16], uint32_t q, const lmots_params *P,
                      uint8_t x[][LMN], uint8_t K[LMN]);
void lmots_digits_from(const uint8_t I[16], uint32_t q, const lmots_params *P,
                       const uint8_t C[LMN], const uint8_t *msg, size_t mlen,
                       uint8_t d[LMOTS_MAX_P]);
int lmots_sign(const uint8_t I[16], uint32_t q, const lmots_params *P,
               uint8_t x[][LMN], const uint8_t C[LMN], const uint8_t *msg,
               size_t mlen, uint8_t *sig);
int lmots_candidate_pub(const uint8_t I[16], uint32_t q, const lmots_params *P,
                        const uint8_t *sig, const uint8_t *msg, size_t mlen,
                        uint8_t K[LMN]);

#endif
