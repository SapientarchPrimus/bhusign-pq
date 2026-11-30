#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attack.h"
#include "hss.h"
#include "keystore.h"
#include "sha256.h"
#include "util.h"

static void usage(void) {
    fprintf(stderr,
        "bhusign - quantum-safe land-record signatures (LMS/HSS)\n"
        "  keygen   <keydir>\n"
        "  sign     <keydir> <anchor-file> <record> <sig-out>     rollback-protected signer\n"
        "  sign-naive <keydir> <record> <sig-out>                 plain signer, no anchor check\n"
        "  verify   <keydir>/public.key <record> <sig>\n"
        "  audit    <ledger-file> <record> <sig>                  verifier-side reuse detector\n"
        "  forge    <public.key> <forged-record> <sig-out> <max-trials> <rec1> <sig1> <rec2> <sig2> [...]\n"
        "  experiment <W4|W8> <reuses> <max-trials>\n");
}

static int load_all(const char *path, uint8_t **buf, size_t *len) {
    if (read_file(path, buf, len) != 0) {
        fprintf(stderr, "cannot read %s\n", path);
        return -1;
    }
    return 0;
}

static int cmd_keygen(const char *dir) {
    if (ks_keygen(dir) != 0) {
        fprintf(stderr, "key generation failed\n");
        return 1;
    }
    printf("keys written to %s (capacity %u records)\n", dir, (unsigned)KS_LEAVES);
    return 0;
}

static int sign_record(const char *dir, const char *rec, const char *out, uint64_t n) {
    uint8_t *msg;
    size_t mlen;
    if (load_all(rec, &msg, &mlen)) {
        return 1;
    }
    uint8_t *sig;
    size_t siglen;
    int rc = ks_sign_leaf(dir, n, msg, mlen, &sig, &siglen);
    free(msg);
    if (rc != 0) {
        fprintf(stderr, "signing failed\n");
        return 1;
    }
    rc = write_file(out, sig, siglen);
    free(sig);
    if (rc != 0) {
        fprintf(stderr, "cannot write %s\n", out);
        return 1;
    }
    printf("signed %s with leaf %llu -> %s\n", rec, (unsigned long long)n, out);
    return 0;
}

static int cmd_sign(const char *dir, const char *anchor, const char *rec, const char *out) {
    char state_path[512];
    snprintf(state_path, sizeof state_path, "%s/state", dir);
    uint64_t n, a;
    if (read_u64_file(state_path, &n) || read_u64_file(anchor, &a)) {
        fprintf(stderr, "cannot read counters\n");
        return 1;
    }
    if (n < a) {
        fprintf(stderr, "ROLLBACK DETECTED: state=%llu but anchor=%llu. Refusing to sign.\n",
                (unsigned long long)n, (unsigned long long)a);
        return 3;
    }
    if (n > a) {
        fprintf(stderr, "anchor behind state (state=%llu anchor=%llu). Refusing to sign.\n",
                (unsigned long long)n, (unsigned long long)a);
        return 3;
    }
    if (n >= KS_LEAVES) {
        fprintf(stderr, "keys exhausted\n");
        return 4;
    }
    if (write_u64_file(anchor, n + 1) || write_u64_file(state_path, n + 1)) {
        fprintf(stderr, "cannot advance counters\n");
        return 1;
    }
    return sign_record(dir, rec, out, n);
}

static int cmd_sign_naive(const char *dir, const char *rec, const char *out) {
    char state_path[512];
    snprintf(state_path, sizeof state_path, "%s/state", dir);
    uint64_t n;
    if (read_u64_file(state_path, &n)) {
        fprintf(stderr, "cannot read state\n");
        return 1;
    }
    if (n >= KS_LEAVES) {
        fprintf(stderr, "keys exhausted\n");
        return 4;
    }
    if (write_u64_file(state_path, n + 1)) {
        fprintf(stderr, "cannot advance state\n");
        return 1;
    }
    return sign_record(dir, rec, out, n);
}

static int cmd_verify(const char *pubpath, const char *rec, const char *sigpath) {
    uint8_t *pub, *msg, *sig;
    size_t publen, mlen, siglen;
    if (load_all(pubpath, &pub, &publen) || load_all(rec, &msg, &mlen) || load_all(sigpath, &sig, &siglen)) {
        return 1;
    }
    int rc = hss_verify(pub, publen, msg, mlen, sig, siglen);
    printf("%s\n", rc == 0 ? "VALID" : "INVALID");
    free(pub);
    free(msg);
    free(sig);
    return rc == 0 ? 0 : 2;
}

static void hex_of(const uint8_t *b, size_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = h[b[i] >> 4];
        out[2 * i + 1] = h[b[i] & 15];
    }
    out[2 * n] = 0;
}

static int cmd_audit(const char *ledger, const char *rec, const char *sigpath) {
    uint8_t *msg, *sig;
    size_t mlen, siglen;
    if (load_all(rec, &msg, &mlen) || load_all(sigpath, &sig, &siglen)) {
        return 1;
    }
    uint8_t I[16];
    uint32_t q;
    if (hss_leaf_identity(sig, siglen, I, &q)) {
        fprintf(stderr, "malformed signature\n");
        return 1;
    }
    uint8_t rd[32];
    sha256_digest(msg, mlen, rd);
    char idhex[33], rdhex[65];
    hex_of(I, 16, idhex);
    hex_of(rd, 32, rdhex);
    char key[64];
    snprintf(key, sizeof key, "%s %u", idhex, (unsigned)q);

    char *old = NULL;
    size_t oldlen = 0;
    uint8_t *ob;
    if (read_file(ledger, &ob, &oldlen) == 0) {
        ob = realloc(ob, oldlen + 1);
        if (!ob) {
            return 1;
        }
        ob[oldlen] = 0;
        old = (char *)ob;
    }
    int reuse = 0;
    if (old) {
        char *line = old;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) {
                *nl = 0;
            }
            char lid[33];
            unsigned lq;
            char lrd[65];
            if (sscanf(line, "%32s %u %64s", lid, &lq, lrd) == 3) {
                if (strcmp(lid, idhex) == 0 && lq == q && strcmp(lrd, rdhex) != 0) {
                    reuse = 1;
                    printf("KEY REUSE DETECTED: leaf %s already signed a different record\n", key);
                }
            }
            line = nl ? nl + 1 : NULL;
        }
    }
    FILE *f = fopen(ledger, "a");
    if (!f) {
        free(old);
        free(msg);
        free(sig);
        return 1;
    }
    fprintf(f, "%s %s\n", key, rdhex);
    fclose(f);
    if (!reuse) {
        printf("ok: leaf %s recorded\n", key);
    }
    free(old);
    free(msg);
    free(sig);
    return reuse ? 5 : 0;
}

static int cmd_forge(int argc, char **argv) {
    const char *pubpath = argv[2];
    const char *recF = argv[3];
    const char *out = argv[4];
    uint64_t cap = strtoull(argv[5], NULL, 10);
    int k = (argc - 6) / 2;
    observed *obs = calloc((size_t)k, sizeof *obs);
    uint8_t **bufs = calloc((size_t)(2 * k), sizeof *bufs);
    size_t *lens = calloc((size_t)(2 * k), sizeof *lens);
    uint8_t *pub = NULL, *mF = NULL;
    size_t publen = 0, lmF = 0;
    int rc = 1;
    if (!obs || !bufs || !lens) {
        goto done;
    }
    if (load_all(pubpath, &pub, &publen) || load_all(recF, &mF, &lmF)) {
        goto done;
    }
    for (int s = 0; s < k; s++) {
        if (load_all(argv[6 + 2 * s], &bufs[2 * s], &lens[2 * s]) ||
            load_all(argv[7 + 2 * s], &bufs[2 * s + 1], &lens[2 * s + 1])) {
            goto done;
        }
        obs[s].msg = bufs[2 * s];
        obs[s].mlen = lens[2 * s];
        obs[s].sig = bufs[2 * s + 1];
        obs[s].siglen = lens[2 * s + 1];
    }
    uint8_t *forged = NULL;
    size_t flen = 0;
    uint64_t trials = 0;
    int ar = attack_forge(obs, k, mF, lmF, cap, &forged, &flen, &trials);
    if (ar == -1) {
        fprintf(stderr, "signatures do not all share one one-time key (need the same leaf)\n");
        goto done;
    }
    if (ar == 1) {
        printf("no forgery found within %llu trials (%d reuses)\n", (unsigned long long)cap, k);
        goto done;
    }
    printf("forgery found after %llu trials using %d signatures on one leaf\n",
           (unsigned long long)trials, k);
    if (write_file(out, forged, flen)) {
        fprintf(stderr, "cannot write %s\n", out);
        free(forged);
        goto done;
    }
    int ok = hss_verify(pub, publen, mF, lmF, forged, flen);
    printf("forged record verifies against the official public key: %s\n", ok == 0 ? "YES" : "NO");
    free(forged);
    rc = ok == 0 ? 0 : 2;
done:
    for (int i = 0; i < 2 * k; i++) {
        free(bufs ? bufs[i] : NULL);
    }
    free(bufs);
    free(lens);
    free(obs);
    free(pub);
    free(mF);
    return rc;
}

static int cmd_experiment(const char *wstr, const char *rstr, const char *capstr) {
    int w = (strcmp(wstr, "W4") == 0) ? 4 : (strcmp(wstr, "W8") == 0) ? 8 : 0;
    if (!w) {
        usage();
        return 1;
    }
    int reuses = atoi(rstr);
    uint64_t cap = strtoull(capstr, NULL, 10);
    uint64_t trials = 0;
    int rc = experiment_forgery(w, reuses, cap, &trials);
    if (rc == 0) {
        printf("%s reuses=%d: forgery found after %llu trials\n", wstr, reuses, (unsigned long long)trials);
    } else {
        printf("%s reuses=%d: no forgery within %llu trials\n", wstr, reuses, (unsigned long long)cap);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 1;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "keygen") == 0 && argc == 3) {
        return cmd_keygen(argv[2]);
    }
    if (strcmp(cmd, "sign") == 0 && argc == 6) {
        return cmd_sign(argv[2], argv[3], argv[4], argv[5]);
    }
    if (strcmp(cmd, "sign-naive") == 0 && argc == 5) {
        return cmd_sign_naive(argv[2], argv[3], argv[4]);
    }
    if (strcmp(cmd, "verify") == 0 && argc == 5) {
        return cmd_verify(argv[2], argv[3], argv[4]);
    }
    if (strcmp(cmd, "audit") == 0 && argc == 5) {
        return cmd_audit(argv[2], argv[3], argv[4]);
    }
    if (strcmp(cmd, "forge") == 0 && argc >= 8 && argc % 2 == 0) {
        return cmd_forge(argc, argv);
    }
    if (strcmp(cmd, "experiment") == 0 && argc == 5) {
        return cmd_experiment(argv[2], argv[3], argv[4]);
    }
    usage();
    return 1;
}
