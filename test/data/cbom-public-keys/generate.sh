#!/usr/bin/env bash
# Public key files for lib/inventory/publicKeys.poku.js. Every file holds a
# public key only; the private keys are made in a scratch directory and
# deleted. Needs OpenSSH (ssh-keygen) and OpenSSL 4.1 (ML-DSA, brainpool).
set -euo pipefail
OUT=${1:-.}
OPENSSL=${OPENSSL:-/opt/homebrew/opt/openssl@4/bin/openssl}
SCRATCH=$(mktemp -d); trap 'rm -rf "$SCRATCH"' EXIT
mkdir -p "$OUT/openssh" "$OUT/openssl"
# One RSA key in every encoding that ssh-keygen and OpenSSL write.
$OPENSSL genrsa -out "$SCRATCH/rsa.pem" 2048 2>/dev/null
ssh-keygen -y -f "$SCRATCH/rsa.pem" | cut -d' ' -f1,2 > "$OUT/openssh/rsa-2048.pub"
ssh-keygen -e -m RFC4716 -f "$OUT/openssh/rsa-2048.pub" | grep -v '^Comment:' > "$OUT/openssh/rsa-2048.rfc4716.pub"
ssh-keygen -e -m PKCS8 -f "$OUT/openssh/rsa-2048.pub" > "$OUT/openssl/rsa-2048.spki.pem"
ssh-keygen -e -m PEM -f "$OUT/openssh/rsa-2048.pub" > "$OUT/openssl/rsa-2048.pkcs1.pem"
$OPENSSL rsa -pubin -in "$OUT/openssl/rsa-2048.spki.pem" -pubout -outform DER -out "$OUT/openssl/rsa-2048.spki.der" 2>/dev/null
$OPENSSL rsa -pubin -in "$OUT/openssl/rsa-2048.spki.pem" -RSAPublicKey_out -outform DER -out "$OUT/openssl/rsa-2048.pkcs1.der" 2>/dev/null
# The other OpenSSH key types: OpenSSL writes the key and its SPKI, ssh-keygen
# writes the same key as an OpenSSH line, so the two writers check each other.
mkpair() {
  name=$1; shift
  $OPENSSL genpkey "$@" -out "$SCRATCH/$name.pem" 2>/dev/null || { echo "openssl cannot make $name" >&2; return 0; }
  if ssh-keygen -y -f "$SCRATCH/$name.pem" 2>/dev/null | cut -d' ' -f1,2 > "$SCRATCH/$name.line" && [ -s "$SCRATCH/$name.line" ]; then
    cp "$SCRATCH/$name.line" "$OUT/openssh/$name.pub"
    $OPENSSL pkey -in "$SCRATCH/$name.pem" -pubout -out "$OUT/openssh/$name.spki.pem"
  else
    echo "ssh-keygen cannot write $name" >&2
  fi
}
mkpair ecdsa-256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
mkpair ecdsa-384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384
mkpair ecdsa-521 -algorithm EC -pkeyopt ec_paramgen_curve:P-521
# ssh-keygen cannot read OpenSSL's Ed25519 or DSA keys, so Ed25519 is an
# OpenSSH key as ssh-keygen writes it (the test derives its SPKI from RFC 8410),
# and the DSA line is written from the numbers OpenSSL prints for its own key,
# next to the SPKI OpenSSL writes for it.
ssh-keygen -q -t ed25519 -N '' -f "$SCRATCH/ed25519"
cut -d' ' -f1,2 "$SCRATCH/ed25519.pub" > "$OUT/openssh/ed25519.pub"
$OPENSSL dsaparam -out "$SCRATCH/dsa.params" 1024 2>/dev/null
$OPENSSL gendsa -out "$SCRATCH/dsa.pem" "$SCRATCH/dsa.params" 2>/dev/null
$OPENSSL dsa -in "$SCRATCH/dsa.pem" -pubout -out "$OUT/openssh/dsa.spki.pem" 2>/dev/null
$OPENSSL dsa -in "$SCRATCH/dsa.pem" -text -noout 2>/dev/null > "$SCRATCH/dsa.txt"
node "$(dirname "$0")/dsa-line.mjs" "$SCRATCH/dsa.txt" > "$OUT/openssh/dsa.pub"
# Keys OpenSSH does not write.
$OPENSSL ecparam -name brainpoolP256r1 -genkey -noout -out "$SCRATCH/bp.pem"
$OPENSSL ec -in "$SCRATCH/bp.pem" -pubout -out "$OUT/openssl/ec-brainpoolP256r1.spki.pem" 2>/dev/null
$OPENSSL genpkey -algorithm ML-DSA-65 -out "$SCRATCH/mldsa.pem"
$OPENSSL pkey -in "$SCRATCH/mldsa.pem" -pubout -out "$OUT/openssl/ml-dsa-65.spki.pem"
ls -R "$OUT"
