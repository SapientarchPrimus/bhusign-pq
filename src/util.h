#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>
#include <stdint.h>

void put_u16(uint8_t *p, uint16_t v);
void put_u32(uint8_t *p, uint32_t v);
uint32_t get_u32(const uint8_t *p);
int random_bytes(uint8_t *buf, size_t n);
int hex_decode(const char *hex, uint8_t *out, size_t outlen);
int read_file(const char *path, uint8_t **buf, size_t *len);
int write_file(const char *path, const uint8_t *buf, size_t len);
int read_u64_file(const char *path, uint64_t *value);
int write_u64_file(const char *path, uint64_t value);
int make_dir(const char *path);

#endif
