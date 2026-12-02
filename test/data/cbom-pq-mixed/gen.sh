#!/usr/bin/env bash
# Regenerates the post-quantum mixed fixtures of issue 4930 with OpenSSL 3.5
# or later. For every ML-KEM, ML-DSA and SLH-DSA parameter set the fixture
# holds the source call, the certificate of the same set, the certificate of
# a different set of the same family, and a standalone public key in PEM and
# DER form, combined into folders that pair the code with each kind of trust
# material. Classical controls (RSA, ECDSA, Ed25519, X25519) pair code with
# certificate the same way.
#
# No private key is committed: keys are generated in a temporary directory
# that is deleted on exit. The manifest.json records the expected canonical
# component of every folder; regenerate it with oracle.sh, never by hand.
#
#   OpenSSL version used for the committed fixtures: 3.5.9
set -eu

out=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
openssl version

SETS_ML_DSA="ml-dsa-44 ml-dsa-65 ml-dsa-87"
SETS_ML_KEM="ml-kem-512 ml-kem-768 ml-kem-1024"
SETS_SLH="slh-dsa-sha2-128s slh-dsa-sha2-128f slh-dsa-sha2-192s slh-dsa-sha2-192f slh-dsa-sha2-256s slh-dsa-sha2-256f slh-dsa-shake-128s slh-dsa-shake-128f slh-dsa-shake-192s slh-dsa-shake-192f slh-dsa-shake-256s slh-dsa-shake-256f"

# The registry name of a set: ml-dsa-65 -> ML-DSA-65,
# slh-dsa-shake-128s -> SLH-DSA-SHAKE-128s.
registry_name() {
  echo "$1" | awk -F- '{
    if ($1 == "ml") { printf "%s-%s-%s", toupper($1), toupper($2), $3 }
    else { printf "%s-%s-%s%s", toupper($1), toupper($2), toupper($3), $4 }
  }'
}

# A different set of the same family, for the folders whose code and
# certificate disagree on the parameter set.
other_set() {
  case "$1" in
    ml-dsa-44) echo ml-dsa-65 ;;
    ml-dsa-65) echo ml-dsa-44 ;;
    ml-dsa-87) echo ml-dsa-44 ;;
    ml-kem-512) echo ml-kem-768 ;;
    ml-kem-768) echo ml-kem-512 ;;
    ml-kem-1024) echo ml-kem-512 ;;
    slh-dsa-*) echo slh-dsa-sha2-256f ;;
  esac
}

# --- an ML-DSA issuer, because an ML-KEM key cannot sign -------------------
openssl req -x509 -newkey ml-dsa-87 -keyout issuer.key -out issuer.crt \
  -days 3650 -nodes -subj "/CN=pq-mixed-issuer" >/dev/null 2>&1

self_signed_cert() { # <alg> <out>
  openssl req -x509 -newkey "$1" -keyout "$1.key" -out "$2" \
    -days 3650 -nodes -subj "/CN=$1" >/dev/null 2>&1
}

issued_cert() { # <alg> <out> (the key cannot sign, so the issuer signs)
  openssl genpkey -algorithm "$1" -out "$1.key" >/dev/null 2>&1
  openssl pkey -in "$1.key" -pubout -out "$1.pub" >/dev/null 2>&1
  openssl x509 -new -force_pubkey "$1.pub" -subj "/CN=$1" \
    -CA issuer.crt -CAkey issuer.key -set_serial 0x"$(openssl rand -hex 8)" \
    -days 3650 -out "$2" >/dev/null 2>&1
}

mkdir -p "$out/certs"
rm -rf "$out"/certs/* "$out"/sets 2>/dev/null || true
mkdir -p "$out/sets"

for set in $SETS_ML_DSA $SETS_SLH; do
  self_signed_cert "$set" "$out/certs/$set.crt"
done
for set in $SETS_ML_KEM; do
  issued_cert "$set" "$out/certs/$set.crt"
  openssl pkey -in "$set.key" -pubout -outform DER -out "$out/certs/$set.pub.der" >/dev/null 2>&1
done

# Standalone public keys for every set (PEM here, DER for ML-KEM above as a
# control for the DER reader).
for set in $SETS_ML_DSA $SETS_ML_KEM $SETS_SLH; do
  if [ ! -f "$set.pub" ]; then
    openssl pkey -in "$set.key" -pubout -out "$set.pub" >/dev/null 2>&1 || {
      openssl genpkey -algorithm "$set" -out "$set.key" >/dev/null 2>&1
      openssl pkey -in "$set.key" -pubout -out "$set.pub" >/dev/null 2>&1
    }
  fi
  cp "$set.pub" "$out/certs/$set.pub.pem"
done

# --- classical controls ----------------------------------------------------
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2048.key >/dev/null 2>&1
openssl req -x509 -new -key rsa2048.key -subj "/CN=rsa-2048" -days 3650 -out "$out/certs/rsa-2048.crt" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa3072.key >/dev/null 2>&1
openssl req -x509 -new -key rsa3072.key -subj "/CN=rsa-3072" -days 3650 -out "$out/certs/rsa-3072.crt" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4096.key >/dev/null 2>&1
openssl req -x509 -new -key rsa4096.key -subj "/CN=rsa-4096" -days 3650 -out "$out/certs/rsa-4096.crt" >/dev/null 2>&1
for bits in 256 384 521; do
  openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:P-$bits" -out "ec$bits.key" >/dev/null 2>&1
  openssl req -x509 -new -key "ec$bits.key" -subj "/CN=ec-p$bits" -days 3650 -out "$out/certs/ec-p$bits.crt" >/dev/null 2>&1
done
openssl genpkey -algorithm ED25519 -out ed25519.key >/dev/null 2>&1
openssl req -x509 -new -key ed25519.key -subj "/CN=ed25519" -days 3650 -out "$out/certs/ed25519.crt" >/dev/null 2>&1
openssl genpkey -algorithm X25519 -out x25519.key >/dev/null 2>&1
openssl pkey -in x25519.key -pubout -out x25519.pub >/dev/null 2>&1
openssl x509 -new -force_pubkey x25519.pub -subj "/CN=x25519" \
  -CA "$out/certs/ec-p256.crt" -CAkey ec256.key -set_serial 0x5 -days 3650 \
  -out "$out/certs/x25519.crt" >/dev/null 2>&1 || {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout ecbackup.key \
    -out "$out/certs/ec-backup-ca.crt" -days 3650 -nodes -subj "/CN=backup" >/dev/null 2>&1
  openssl x509 -new -force_pubkey x25519.pub -subj "/CN=x25519" \
    -CA "$out/certs/ec-backup-ca.crt" -CAkey ecbackup.key -set_serial 0x5 -days 3650 \
    -out "$out/certs/x25519.crt" >/dev/null 2>&1
}

# --- the folder matrix -----------------------------------------------------
write_call() { # <dir> <node type string>
  mkdir -p "$1"
  printf "const { generateKeyPairSync } = require('node:crypto');\nconst kp = generateKeyPairSync('%s');\n" "$2" \
    > "$1/keys.js"
}

write_classical_call() { # <dir> <js body>
  mkdir -p "$1"
  printf "const { generateKeyPairSync } = require('node:crypto');\n%s\n" "$2" > "$1/keys.js"
}

RSA_CALL="const kp = generateKeyPairSync('rsa', { modulusLength: 2048 });"
EC_CALL="const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });"

rm -rf "$out"/ml-dsa "$out"/ml-kem "$out"/slh-dsa "$out"/classical

for set in $SETS_ML_DSA; do
  other=$(other_set "$set")
  write_call "$out/ml-dsa/$set-code-only" "$set"
  write_call "$out/ml-dsa/$set-same-cert" "$set"
  cp "$out/certs/$set.crt" "$out/ml-dsa/$set-same-cert/"
  write_call "$out/ml-dsa/$set-other-cert" "$set"
  cp "$out/certs/$other.crt" "$out/ml-dsa/$set-other-cert/"
  write_call "$out/ml-dsa/$set-standalone-key" "$set"
  cp "$out/certs/$set.pub.pem" "$out/ml-dsa/$set-standalone-key/"
  write_call "$out/ml-dsa/$set-everything" "$set"
  cp "$out/certs/$set.crt" "$out/certs/$other.crt" "$out/certs/$set.pub.pem" \
    "$out/ml-dsa/$set-everything/"
done

for set in $SETS_ML_KEM; do
  other=$(other_set "$set")
  write_call "$out/ml-kem/$set-code-only" "$set"
  write_call "$out/ml-kem/$set-same-cert" "$set"
  cp "$out/certs/$set.crt" "$out/ml-kem/$set-same-cert/"
  write_call "$out/ml-kem/$set-other-cert" "$set"
  cp "$out/certs/$other.crt" "$out/ml-kem/$set-other-cert/"
  write_call "$out/ml-kem/$set-standalone-key" "$set"
  cp "$out/certs/$set.pub.pem" "$out/certs/$set.pub.der" "$out/ml-kem/$set-standalone-key/"
  write_call "$out/ml-kem/$set-everything" "$set"
  cp "$out/certs/$set.crt" "$out/certs/$other.crt" "$out/certs/$set.pub.pem" \
    "$out/certs/$set.pub.der" "$out/ml-kem/$set-everything/"
done

for set in $SETS_SLH; do
  write_call "$out/slh-dsa/$set-code-only" "$set"
  write_call "$out/slh-dsa/$set-same-cert" "$set"
  cp "$out/certs/$set.crt" "$out/slh-dsa/$set-same-cert/"
  write_call "$out/slh-dsa/$set-standalone-key" "$set"
  cp "$out/certs/$set.pub.pem" "$out/slh-dsa/$set-standalone-key/"
  write_call "$out/slh-dsa/$set-everything" "$set"
  cp "$out/certs/$set.crt" "$out/certs/$set.pub.pem" "$out/slh-dsa/$set-everything/"
done

write_classical_call "$out/classical/rsa-2048" "$RSA_CALL"
cp "$out/certs/rsa-2048.crt" "$out/classical/rsa-2048/"
write_classical_call "$out/classical/rsa-3072-cert-only" "const kp = generateKeyPairSync('rsa', { modulusLength: 3072 });"
cp "$out/certs/rsa-3072.crt" "$out/classical/rsa-3072-cert-only/"
write_classical_call "$out/classical/rsa-4096-cert-only" "const kp = generateKeyPairSync('rsa', { modulusLength: 4096 });"
cp "$out/certs/rsa-4096.crt" "$out/classical/rsa-4096-cert-only/"
write_classical_call "$out/classical/ec-p256" "$EC_CALL"
cp "$out/certs/ec-p256.crt" "$out/classical/ec-p256/"
write_classical_call "$out/classical/ec-p384-cert-only" "const kp = generateKeyPairSync('ec', { namedCurve: 'P-384' });"
cp "$out/certs/ec-p384.crt" "$out/classical/ec-p384-cert-only/"
write_classical_call "$out/classical/ec-p521-cert-only" "const kp = generateKeyPairSync('ec', { namedCurve: 'P-521' });"
cp "$out/certs/ec-p521.crt" "$out/classical/ec-p521-cert-only/"
write_classical_call "$out/classical/ed25519" "const kp = generateKeyPairSync('ed25519');"
cp "$out/certs/ed25519.crt" "$out/classical/ed25519/"
write_classical_call "$out/classical/x25519" "const kp = generateKeyPairSync('x25519');"
cp "$out/certs/x25519.crt" "$out/classical/x25519/"

# The certs directory holds the plain trust material of every set, scanned
# alone as the certificate-only control.
echo "fixtures written under $out"
