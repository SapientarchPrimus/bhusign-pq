#ifndef KEYSTORE_H
#define KEYSTORE_H

#include <stddef.h>
#include <stdint.h>

#define KS_TOP_H 10
#define KS_BOT_H 5
#define KS_BOTTOMS 32
#define KS_LEAVES (KS_BOTTOMS * (1u << KS_BOT_H))

int ks_keygen(const char *dir);
int ks_load_public(const char *dir, uint8_t pub[60]);
int ks_sign_leaf(const char *dir, uint64_t leaf, const uint8_t *msg, size_t mlen,
                 uint8_t **sig, size_t *siglen);

#endif
