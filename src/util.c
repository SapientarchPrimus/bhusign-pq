#ifdef _WIN32
#define _CRT_RAND_S
#endif

#include "util.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int random_bytes(uint8_t *buf, size_t n) {
#ifdef _WIN32
    size_t i = 0;
    while (i < n) {
        unsigned int v;
        if (rand_s(&v)) {
            return -1;
        }
        for (int k = 0; k < 4 && i < n; k++) {
            buf[i++] = (uint8_t)(v >> (8 * k));
        }
    }
    return 0;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) {
        return -1;
    }
    size_t r = fread(buf, 1, n, f);
    fclose(f);
    return r == n ? 0 : -1;
#endif
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_decode(const char *hex, uint8_t *out, size_t outlen) {
    size_t len = strlen(hex);
    if (len != 2 * outlen) {
        return -1;
    }
    for (size_t i = 0; i < outlen; i++) {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int read_file(const char *path, uint8_t **buf, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    uint8_t *b = malloc(sz > 0 ? (size_t)sz : 1);
    if (!b) {
        fclose(f);
        return -1;
    }
    size_t r = fread(b, 1, (size_t)sz, f);
    fclose(f);
    if (r != (size_t)sz) {
        free(b);
        return -1;
    }
    *buf = b;
    *len = (size_t)sz;
    return 0;
}

int write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        return -1;
    }
    size_t w = fwrite(buf, 1, len, f);
    int rc = fclose(f);
    return (w == len && rc == 0) ? 0 : -1;
}

int read_u64_file(const char *path, uint64_t *value) {
    FILE *f = fopen(path, "r");
    if (!f) {
        *value = 0;
        return 0;
    }
    unsigned long long v = 0;
    int ok = fscanf(f, "%llu", &v);
    fclose(f);
    if (ok != 1) {
        return -1;
    }
    *value = (uint64_t)v;
    return 0;
}

int write_u64_file(const char *path, uint64_t value) {
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    fprintf(f, "%llu\n", (unsigned long long)value);
    return fclose(f) == 0 ? 0 : -1;
}

int make_dir(const char *path) {
#ifdef _WIN32
    if (_mkdir(path) != 0 && errno != EEXIST) {
        return -1;
    }
#else
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
#endif
    return 0;
}
