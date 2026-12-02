#!/usr/bin/env bash
# Build the container fixtures (PEM bundles, DER, PKCS#7, PKCS#12, JKS, JCEKS,
# TRUSTED CERTIFICATE) from the certificates gen.mjs wrote to <out>/single.
# Needs OpenSSL 3.2+ (for -jdktrust) and keytool. No private key is written
# to <out>.
set -euo pipefail
OUT=${1:-lab}; S="$OUT/single"; C="$OUT/containers"
OPENSSL=${OPENSSL:-openssl}; KEYTOOL=${KEYTOOL:-keytool}
SCRATCH=$(mktemp -d); trap 'rm -rf "$SCRATCH"' EXIT
rm -rf "$C"; mkdir -p "$C"
cat "$S/rsa-exp-2p64plus1.crt" "$S/good-rsa.crt" > "$C/chain.pem"
cat "$S/ec-brainpoolP256r1.crt" "$S/rsa-no-null.crt" "$S/name-printable-at.crt" "$S/ec-p256.crt" "$S/good-rsa.crt" > "$C/mixed-bundle.pem"
cat "$S/good-rsa.der" "$S/rsa-no-null.der" > "$C/concat.der"
cat "$S/rsa-exp-2p64plus1.crt" "$S/good-rsa.crt" > "$SCRATCH/both.pem"
cat "$S/ec-p256.crt" "$S/good-rsa.crt" > "$SCRATCH/good2.pem"
cat "$S/ec-brainpoolP256r1.crt" "$S/ec-secp256k1.crt" "$S/good-rsa.crt" > "$SCRATCH/bp.pem"
$OPENSSL crl2pkcs7 -nocrl -certfile "$SCRATCH/both.pem" -outform DER -out "$C/bundle.p7b"
$OPENSSL crl2pkcs7 -nocrl -certfile "$SCRATCH/both.pem" -out "$C/bundle-pem.p7b"
p12() { $OPENSSL pkcs12 -export -nokeys "$@"; }
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/both.pem" -passout pass:changeit -out "$C/truststore.p12"
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/both.pem" -passout pass: -out "$C/truststore-empty-pass.p12"
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/both.pem" -passout pass:changeit -nomac -out "$C/truststore-nomac.p12"
p12 -legacy -in "$SCRATCH/both.pem" -passout pass:changeit -out "$C/truststore-legacy.p12"
p12 -in "$SCRATCH/good2.pem" -passout pass:changeit -out "$C/truststore-not-java-trusted.p12"
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/good2.pem" -passout pass:changeit -out "$C/truststore-control.p12"
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/bp.pem" -passout pass:changeit -out "$C/truststore-brainpool.p12"
p12 -jdktrust anyExtendedKeyUsage -in "$SCRATCH/both.pem" -passout pass:not-a-default -out "$C/truststore-other-password.p12"
$OPENSSL x509 -in "$S/good-rsa.crt" -trustout -addtrust serverAuth -out "$C/trusted-good.pem"
$OPENSSL x509 -in "$S/rsa-exp-2p64plus1.crt" -trustout -addtrust serverAuth -addreject clientAuth -out "$C/trusted-refused.pem"
sed -e 's/BEGIN CERTIFICATE/BEGIN X509 CERTIFICATE/' -e 's/END CERTIFICATE/END X509 CERTIFICATE/' "$S/rsa-no-null.crt" > "$C/legacy-label-refused.pem"
{
  cat "$S/good-rsa.crt"
  printf -- '-----BEGIN CERTIFICATE-----\nMIIBbroken!!!base64\n-----END CERTIFICATE-----\n'
  cat "$S/ec-p256.crt"
} > "$C/corrupt-middle.pem"
for t in JKS JCEKS PKCS12; do
  for c in good-rsa rsa-exp-2p64plus1 ec-brainpoolP256r1 rsa-no-null ec-p256; do
    $KEYTOOL -importcert -noprompt -storetype "$t" -keystore "$SCRATCH/ks.$t" -storepass changeit -alias "$c" -file "$S/$c.crt" >/dev/null
  done
done
cp "$SCRATCH/ks.JKS" "$C/truststore.jks"
cp "$SCRATCH/ks.JCEKS" "$C/truststore.jceks"
cp "$SCRATCH/ks.PKCS12" "$C/truststore-keytool.p12"
chmod 644 "$C"/*
ls "$C"
