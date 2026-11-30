#ifndef ATTACK_H
#define ATTACK_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *sig;
    size_t siglen;
    const uint8_t *msg;
    size_t mlen;
} observed;

int hss_leaf_identity(const uint8_t *sig, size_t siglen, uint8_t I[16], uint32_t *q);

int attack_forge(const observed *obs, int k, const uint8_t *fmsg, size_t fmlen,
                 uint64_t max_trials, uint8_t **out, size_t *outlen, uint64_t *trials);

int experiment_forgery(int w_bits, int reuses, uint64_t cap, uint64_t *trials);

#endif
