# BhuSign-PQ

Quantum-safe, rollback-resistant signatures for digital land records, built on
LMS/HSS hash-based signatures (RFC 8554, NIST SP 800-208). Targets SDG 16.6
(effective, accountable institutions) and SDG 1.4 (secure land tenure).

## Why

Hash-based signatures are the post-quantum choice for long-lived records, but
they are stateful: each one-time key may sign at most once. If a signer's state
is rolled back (restored disk image, cloned VM, copied state file), the same
one-time key can sign two different records. The signature then leaks secret
chain values, and an attacker can forge signatures that a standard verifier
accepts. BhuSign-PQ implements the signer, a rollback guard, a reuse detector,
and the attack, so each claim can be checked.

## Layout

    src/sha256.*    SHA-256 (no external libraries)
    src/util.*      file, hex and integer helpers, OS randomness
    src/lmots.*     LM-OTS (Winternitz, W8 and W4) and checksum digits
    src/lms.*       LMS Merkle trees, signing and verification
    src/hss.*       two-level HSS verification (RFC 8554 format)
    src/keystore.*  BhuSign key hierarchy: 1 top tree, 32 bottom trees, 1024 records
    src/attack.*    key-reuse forgery and the forgery-cost experiment
    src/main.c      command-line tool (bin/bhusign)
    tests/          known-answer tests (NIST SHA-256, RFC 8554 Test Cases 1 and 2)
    demo/demo.sh    end-to-end attack and defence walkthrough
    win/run_all.bat the same walkthrough on Windows (needs the release .exe files)
    dashboard/      browser dashboard that drives bhusign step by step
    docs/           architecture diagram, forgery-cost experiment and chart

## Build and test

Linux or macOS with gcc or clang:

    make all
    make test
    sh demo/demo.sh

Windows: build with MinGW (`mingw32-make`), or open the files in a C11
compiler. The code uses `rand_s` on Windows and `/dev/urandom` elsewhere.

## Dashboard

A browser page that runs every step with buttons and shows the real commands and
output underneath. It needs Python 3 and the built program (`make all` on Linux or
macOS; on Windows put `bhusign.exe` and `test_all.exe` from the v1.0 release into `win/`).

    python dashboard/server.py        (or double-click dashboard\run_dashboard.bat)

It opens http://127.0.0.1:8765/ and only listens on your own machine. Working files
go to `dashboard/work/`.

## Commands

    bhusign keygen <keydir>
    bhusign sign <keydir> <anchor-file> <record> <sig-out>   rollback-protected signer
    bhusign sign-naive <keydir> <record> <sig-out>            signer without the anchor check
    bhusign verify <keydir>/public.key <record> <sig>
    bhusign audit <ledger> <record> <sig>                     verifier-side reuse detector
    bhusign forge <public.key> <forged-record> <sig-out> <max-trials> <rec1> <sig1> [...]
    bhusign experiment <W4|W8> <reuses> <max-trials>

## Design

Key hierarchy: a top LMS tree (height 10, W8) certifies 32 bottom LMS trees
(height 5, W8). Each bottom tree gives 32 one-time keys, so the key supports
1024 records. Signatures are 2804 bytes.

Rollback protection: `sign` keeps two counters, the signer state and a separate
anchor. It refuses to sign unless state equals anchor, and it advances the anchor
before the state. A rollback of the state alone is therefore detected. The anchor
must live somewhere an attacker cannot roll back (a hardware monotonic counter,
or a registry or ledger that stores the anchor off the signing machine).

Reuse detection: `audit` keeps a ledger of (leaf identity, record hash). Any leaf
seen with a second, different record is reported as KEY REUSE.

## Results

Test suite (`make test`): 12 of 12 pass. SHA-256 matches NIST vectors. RFC 8554
Test Cases 1 and 2 verify, and altered messages, altered signatures and wrong
keys are rejected. The C signatures from `keygen` and `sign` also verify with the
independent Python reference implementation hsslms 0.1.3.

Forgery cost. The attacker needs two or more signatures on one leaf. The cost
falls steeply as the number of reuses rises, because more observed chain values
give a lower minimum at each digit position. Measured under W8 (fresh keys,
random messages):

| Reuses | Runs | Median tries to forge |
|--------|------|-----------------------|
| 2      | 5    | none found in 30 million (all runs) |
| 3      | 12   | about 1.5 million (3 runs found none in 30 million) |
| 4      | 40   | 5,809 |
| 6      | 40   | 262 |
| 8      | 40   | 67 |
| 16     | 40   | 5.5 |

Full data: `docs/forgery_cost.csv` (`python docs/cost_experiment.py` reruns it),
chart: `docs/forgery_cost.png` (`python docs/plot_cost.py`).

A forged record with 8 reuses took 211 trials, and the forged signature verifies
under both the C verifier and the Python reference.

Note on the cost model: a simple independence estimate (multiplying the
per-digit acceptance rates) underestimates the cost at two reuses, because the
checksum digits depend on the message digits. The measured numbers above are the
ones to rely on.

## Limits

- Protection depends on the anchor being stored outside the attacker's reach.
  A software-only anchor on the same disk does not stop a full-disk restore.
- The forgery is shown on the bottom-tree one-time keys. The top certificate
  keys are not attacked here.
- This is a teaching and evaluation implementation. It is not reviewed for side
  channels and does not handle concurrent signers.
