#ifndef HSS_H
#define HSS_H

#include <stddef.h>
#include <stdint.h>

#define HSS_TWO_LEVEL_PUB_LEN (4 + 56)

int hss_verify(const uint8_t *pub, size_t publen, const uint8_t *msg, size_t mlen,
               const uint8_t *sig, size_t siglen);

#endif
