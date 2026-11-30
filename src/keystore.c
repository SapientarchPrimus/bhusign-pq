#include "keystore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hss.h"
#include "lms.h"
#include "sha256.h"
#include "util.h"

static void derive(const uint8_t master[LMN], const char *label, uint32_t idx,
                   uint8_t *out, size_t outlen) {
    sha256_ctx c;
    uint8_t b[4];
    uint8_t d[32];
    sha256_init(&c);
    sha256_update(&c, label, strlen(label));
    put_u32(b, idx);
    sha256_update(&c, b, 4);
    sha256_update(&c, master, LMN);
    sha256_final(&c, d);
    memcpy(out, d, outlen);
}

static void top_key(const uint8_t master[LMN], lms_key *k) {
    lms_params_get(KS_TOP_H == 10 ? 6 : 5, &k->P);
    lmots_params_get(4, &k->O);
    derive(master, "bhusign-I-top", 0, k->I, 16);
    derive(master, "bhusign-seed-top", 0, k->seed, LMN);
}

static void bottom_key(const uint8_t master[LMN], uint32_t i, lms_key *k) {
    lms_params_get(5, &k->P);
    lmots_params_get(4, &k->O);
    derive(master, "bhusign-I-bottom", i, k->I, 16);
    derive(master, "bhusign-seed-bottom", i, k->seed, LMN);
}

static int load_master(const char *dir, uint8_t master[LMN]) {
    char path[512];
    snprintf(path, sizeof path, "%s/master.key", dir);
    uint8_t *b;
    size_t len;
    if (read_file(path, &b, &len) != 0 || len != LMN) {
        free(b);
        return -1;
    }
    memcpy(master, b, LMN);
    free(b);
    return 0;
}

int ks_keygen(const char *dir) {
    uint8_t master[LMN];
    char path[512];
    if (make_dir(dir) != 0) {
        return -1;
    }
    if (random_bytes(master, LMN) != 0) {
        return -1;
    }
    snprintf(path, sizeof path, "%s/master.key", dir);
    if (write_file(path, master, LMN) != 0) {
        return -1;
    }

    lms_key top;
    top_key(master, &top);
    size_t ttree_len = lms_tree_bytes(&top.P);
    uint8_t *Ttop = malloc(ttree_len);
    if (!Ttop || lms_build_tree(&top, Ttop) != 0) {
        free(Ttop);
        return -1;
    }
    uint8_t toppub[LMS_PUB_LEN];
    lms_pub_from_tree(&top, Ttop, toppub);

    uint8_t pub[60];
    put_u32(pub, 2);
    memcpy(pub + 4, toppub, LMS_PUB_LEN);
    snprintf(path, sizeof path, "%s/public.key", dir);
    if (write_file(path, pub, sizeof pub) != 0) {
        free(Ttop);
        return -1;
    }

    size_t cert_len = lms_sig_len(&top.P, &top.O);
    uint8_t *certs = malloc(cert_len * KS_BOTTOMS);
    size_t bt_len = lms_tree_bytes(&(lms_params){0, KS_BOT_H});
    uint8_t *Tbot = malloc(bt_len);
    if (!certs || !Tbot) {
        free(Ttop);
        free(certs);
        free(Tbot);
        return -1;
    }
    for (uint32_t i = 0; i < KS_BOTTOMS; i++) {
        lms_key bot;
        bottom_key(master, i, &bot);
        lms_params bp;
        lms_params_get(5, &bp);
        bot.P = bp;
        lms_build_tree(&bot, Tbot);
        uint8_t botpub[LMS_PUB_LEN];
        lms_pub_from_tree(&bot, Tbot, botpub);
        uint8_t C[LMN];
        random_bytes(C, LMN);
        lms_sign(&top, Ttop, i, C, botpub, LMS_PUB_LEN, certs + (size_t)i * cert_len);
    }
    snprintf(path, sizeof path, "%s/certs.bin", dir);
    int rc = write_file(path, certs, cert_len * KS_BOTTOMS);
    snprintf(path, sizeof path, "%s/state", dir);
    if (rc == 0) {
        rc = write_u64_file(path, 0);
    }
    free(Ttop);
    free(certs);
    free(Tbot);
    return rc;
}

int ks_load_public(const char *dir, uint8_t pub[60]) {
    char path[512];
    snprintf(path, sizeof path, "%s/public.key", dir);
    uint8_t *b;
    size_t len;
    if (read_file(path, &b, &len) != 0 || len != 60) {
        free(b);
        return -1;
    }
    memcpy(pub, b, 60);
    free(b);
    return 0;
}

int ks_sign_leaf(const char *dir, uint64_t leaf, const uint8_t *msg, size_t mlen,
                 uint8_t **sig, size_t *siglen) {
    if (leaf >= KS_LEAVES) {
        return -1;
    }
    uint8_t master[LMN];
    if (load_master(dir, master) != 0) {
        return -1;
    }
    char path[512];
    snprintf(path, sizeof path, "%s/certs.bin", dir);
    uint8_t *certs;
    size_t certs_len;
    if (read_file(path, &certs, &certs_len) != 0) {
        return -1;
    }

    lms_key top;
    top_key(master, &top);
    size_t cert_len = lms_sig_len(&top.P, &top.O);
    uint32_t i = (uint32_t)(leaf >> KS_BOT_H);
    uint32_t j = (uint32_t)(leaf & ((1u << KS_BOT_H) - 1));

    lms_key bot;
    bottom_key(master, i, &bot);
    lms_params_get(5, &bot.P);
    lmots_params_get(4, &bot.O);
    uint8_t *Tbot = malloc(lms_tree_bytes(&bot.P));
    if (!Tbot) {
        free(certs);
        return -1;
    }
    lms_build_tree(&bot, Tbot);
    uint8_t botpub[LMS_PUB_LEN];
    lms_pub_from_tree(&bot, Tbot, botpub);

    uint8_t C[LMN];
    random_bytes(C, LMN);
    size_t bsig_len = lms_sig_len(&bot.P, &bot.O);
    uint8_t *bsig = malloc(bsig_len);
    if (!bsig) {
        free(Tbot);
        free(certs);
        return -1;
    }
    lms_sign(&bot, Tbot, j, C, msg, mlen, bsig);

    size_t total = 4 + cert_len + LMS_PUB_LEN + bsig_len;
    uint8_t *out = malloc(total);
    if (!out) {
        free(bsig);
        free(Tbot);
        free(certs);
        return -1;
    }
    put_u32(out, 1);
    memcpy(out + 4, certs + (size_t)i * cert_len, cert_len);
    memcpy(out + 4 + cert_len, botpub, LMS_PUB_LEN);
    memcpy(out + 4 + cert_len + LMS_PUB_LEN, bsig, bsig_len);

    free(bsig);
    free(Tbot);
    free(certs);
    *sig = out;
    *siglen = total;
    return 0;
}
