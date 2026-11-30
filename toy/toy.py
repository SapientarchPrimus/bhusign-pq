P = 101


def F(x):
    return (x * x + 1) % P


def G(a, b):
    return (3 * a + 5 * b + 7) % P


def walk(x, n):
    for _ in range(n):
        x = F(x)
    return x


def digits(m, C):
    d = (m * m + C) % 16
    a1, a2 = d // 4, d % 4
    c = 6 - (a1 + a2)
    return [a1, a2, c // 4, c % 4], d, c


def ots_key(xs):
    ys = [walk(x, 3) for x in xs]
    return ys, G(G(ys[0], ys[1]), G(ys[2], ys[3]))


SEEDS = [[5, 12, 23, 40], [8, 9, 10, 11], [17, 19, 21, 29], [33, 34, 39, 41]]
K = [ots_key(xs)[1] for xs in SEEDS]
N01, N23 = G(K[0], K[1]), G(K[2], K[3])
ROOT = G(N01, N23)
PATH0 = [K[1], N23]


def sign(m, C):
    a, d, c = digits(m, C)
    return [walk(x, ai) for x, ai in zip(SEEDS[0], a)], a, d, c


def root_from(m, C, s):
    a, _, _ = digits(m, C)
    ys = [walk(si, 3 - ai) for si, ai in zip(s, a)]
    k = G(G(ys[0], ys[1]), G(ys[2], ys[3]))
    return G(G(k, PATH0[0]), PATH0[1]), ys, k


def main():
    print("chains of leaf 0:")
    for x in SEEDS[0]:
        print("  ", [walk(x, j) for j in range(4)])
    print("leaf keys K =", K, " N01 =", N01, " N23 =", N23, " ROOT =", ROOT)

    sA, aA, dA, cA = sign(17, 3)
    print("\nsign A m=17 C=3: d =", dA, "digits", aA, "checksum", cA, "sig", sA)
    r, ys, k = root_from(17, 3, sA)
    print("verify A: chain ends", ys, "K =", k, "root =", r, "VALID" if r == ROOT else "INVALID")
    r, ys, k = root_from(18, 3, sA)
    print("verify tampered m=18: chain ends", ys, "K =", k, "root =", r, "VALID" if r == ROOT else "INVALID")

    sB, aB, dB, cB = sign(23, 5)
    print("\nreuse: sign B m=23 C=5: d =", dB, "digits", aB, "sig", sB)
    low = [min(x, y) for x, y in zip(aA, aB)]
    base = [sA[i] if aA[i] <= aB[i] else sB[i] for i in range(4)]
    print("lowest known digits", low, "values", base)
    for C in range(16):
        f, d, c = digits(29, C)
        if all(fi >= li for fi, li in zip(f, low)):
            forged = [walk(base[i], f[i] - low[i]) for i in range(4)]
            r, _, _ = root_from(29, C, forged)
            print("forge Mallory m=29: C =", C, "digits", f, "sig", forged, "root =", r,
                  "VALID" if r == ROOT else "INVALID")
            break


if __name__ == "__main__":
    main()
