#!/bin/sh
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
B="$ROOT/bin/bhusign"
W="$(mktemp -d)"
cd "$W"

echo "== 1. Key generation (official public key written to keys/public.key)"
"$B" keygen keys
cp keys/state state.backup

printf 'Parcel 4417, Hobli Ramanagara, owner: Ravi Kumar\n' > recA.txt
printf 'Parcel 4417, Hobli Ramanagara, owner: Mallory\n' > recF.txt

echo
echo "== 2. Honest owner signs the record with rollback protection"
"$B" sign keys anchor recA.txt sigA.bin
"$B" verify keys/public.key recA.txt sigA.bin

echo
echo "== 3. Attacker restores an old disk image (state rolled back to 0)"
cp state.backup keys/state

echo
echo "== 4. Protected signer refuses to reuse the one-time key"
set +e
"$B" sign keys anchor recF.txt sigF.bin
echo "signer exit code: $?"
set -e

echo
echo "== 5. Same attacker drives the naive signer and signs 8 records on leaf 0"
ARGS="recA.txt sigA.bin"
i=0
while [ "$i" -lt 8 ]; do
    i=$((i + 1))
    printf 'Parcel 4417, Hobli Ramanagara, transfer %d to Mallory\n' "$i" > "r$i.txt"
    cp state.backup keys/state
    "$B" sign-naive keys "r$i.txt" "s$i.bin" > /dev/null
    ARGS="$ARGS r$i.txt s$i.bin"
done

echo
echo "== 6. Verifier-side audit ledger flags the reuse"
rm -f ledger.txt
"$B" audit ledger.txt recA.txt sigA.bin
i=1
while [ "$i" -le 8 ]; do
    set +e
    "$B" audit ledger.txt "r$i.txt" "s$i.bin"
    set -e
    i=$((i + 1))
done

echo
echo "== 7. Forge a record for Mallory from the 9 signatures on leaf 0"
set +e
"$B" forge keys/public.key recF.txt forged.sig 500000000 $ARGS
set -e

echo
echo "== 8. Official verifier on the forged signature"
"$B" verify keys/public.key recF.txt forged.sig

echo
echo "Working files left in $W"
