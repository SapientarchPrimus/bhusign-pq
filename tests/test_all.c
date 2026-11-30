#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/hss.h"
#include "../src/lms.h"
#include "../src/lmots.h"
#include "../src/sha256.h"
#include "../src/util.h"
#include "vectors.h"

static int failures = 0;

static void check(int ok, const char *name) {
    printf("%-58s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) {
        failures++;
    }
}

static void hex_to_hash_compare(const char *msg, size_t mlen, const char *expect_hex, const char *name) {
    uint8_t d[32], e[32];
    sha256_digest(msg, mlen, d);
    hex_decode(expect_hex, e, 32);
    check(memcmp(d, e, 32) == 0, name);
}

static void test_sha256(void) {
    hex_to_hash_compare("", 0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "SHA-256 empty string (NIST)");
    hex_to_hash_compare("abc", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA-256 abc (NIST)");
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    hex_to_hash_compare(m2, strlen(m2),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "SHA-256 56-byte NIST message");
    sha256_ctx c;
    sha256_init(&c);
    for (int i = 0; i < 1000000 / 1000; i++) {
        char chunk[1000];
        memset(chunk, 'a', sizeof chunk);
        sha256_update(&c, chunk, sizeof chunk);
    }
    uint8_t d[32], e[32];
    sha256_final(&c, d);
    hex_decode("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", e, 32);
    check(memcmp(d, e, 32) == 0, "SHA-256 one million 'a' (NIST, streamed)");
}

static void test_rfc8554_case(const char *pub_hex, const char *msg_hex, const char *sig_hex, const char *label) {
    size_t publen = strlen(pub_hex) / 2;
    uint8_t *pubb = malloc(publen);
    uint8_t *msg = malloc(strlen(msg_hex) / 2);
    uint8_t *sig = malloc(strlen(sig_hex) / 2);
    size_t mlen = strlen(msg_hex) / 2;
    size_t siglen = strlen(sig_hex) / 2;
    hex_decode(pub_hex, pubb, publen);
    hex_decode(msg_hex, msg, mlen);
    hex_decode(sig_hex, sig, siglen);
    char name[128];

    snprintf(name, sizeof name, "%s: RFC 8554 signature verifies", label);
    check(hss_verify(pubb, publen, msg, mlen, sig, siglen) == 0, name);

    msg[0] ^= 0x01;
    snprintf(name, sizeof name, "%s: altered message rejected", label);
    check(hss_verify(pubb, publen, msg, mlen, sig, siglen) != 0, name);
    msg[0] ^= 0x01;

    sig[siglen / 2] ^= 0x80;
    snprintf(name, sizeof name, "%s: altered signature rejected", label);
    check(hss_verify(pubb, publen, msg, mlen, sig, siglen) != 0, name);
    sig[siglen / 2] ^= 0x80;

    pubb[publen - 1] ^= 0x01;
    snprintf(name, sizeof name, "%s: wrong public key rejected", label);
    check(hss_verify(pubb, publen, msg, mlen, sig, siglen) != 0, name);

    free(pubb);
    free(msg);
    free(sig);
}

int main(void) {
    test_sha256();
    test_rfc8554_case(RFC8554_TC1_PUB, RFC8554_TC1_MSG, RFC8554_TC1_SIG, "RFC 8554 test case 1");
    test_rfc8554_case(RFC8554_TC2_PUB, RFC8554_TC2_MSG, RFC8554_TC2_SIG, "RFC 8554 test case 2");
    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "ALL PASSED", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
