#!/usr/bin/env bash
# Regenerates the certificate fixtures for the CBOM certificate tests with
# real tools. Nothing here is hand-written or hand-edited.
#
#   test/data/cbom-certs/gen.sh
#
# Produces (committed):
#   generated/rootA.crt rootB.crt intA.crt intB.crt leaf.crt
#       two roots, one intermediate key certified twice (intA by rootA, intB
#       cross-signed by rootB: same SPKI, different fingerprints), and a leaf
#       issued by intA
#   generated/ca-certificates.crt    rootA + rootB + intA bundle
#   generated/twins-bundle.crt       rootA + intA + intB in ONE file
#   generated/fullchain.pem          leaf + intA
#   generated/cacerts.p12            JDK-style PKCS#12 truststore (keytool)
#   generated/mldsa65-root.pem mldsa44-int.pem ecdsa-leaf.pem
#   generated/mlkem768-leaf.pem slhdsa-root.pem sha1-root.pem
#       post-quantum set, mirroring safer-exec's testdata/pqc/gen.sh
#   generated/tls-secret.yaml        kubernetes.io/tls secret (base64 bundle)
#   generated/secp256k1.crt prime256v1.crt prime256v1-ka.crt
#       the issue 5016 curve set: a refused curve with usages, its P-256
#       twin, and a P-256 key whose only usage is keyAgreement
#   generated/composite-root.crt  self-signed root whose key and signature
#       OIDs carry the RFC 10073 composite identifier (issue 4983)
#   generated/p256-rootA.pem p256-intA.pem p256-leafA.pem
#   generated/p256-rootB.pem p256-intB.pem p256-leafB.pem
#   generated/p256-intC.pem p256-leafC.pem
#   generated/p256-chainA.pem p256-chainB.pem p256-chainC.pem
#       the issue 4977 chains: P-256 at every level, a P-256 intermediate
#       under a P-384 root with an RSA leaf, and the P-384 control chain
#       with a P-256 leaf; each chain file holds the leaf and its
#       intermediates the way a server presents them, without the root.
#       These fixtures carry 7305-day validity so the expiry rules stay
#       quiet for at least ten years.
#   generated/hss-lms-root.pem xmss-root.pem xmssmt-root.pem
#   generated/hashslhdsa-root.pem hashmldsa65-root.pem ecdsa-p384-root.pem
#   generated/hss-lms-mldsa65-leaf.pem xmss-mldsa65-leaf.pem
#   generated/xmssmt-mldsa65-leaf.pem hashslhdsa-mldsa65-leaf.pem
#   generated/hashmldsa65-mldsa65-leaf.pem ecdsa-p384-mldsa65-leaf.pem
#   generated/lms-lms-leaf.pem xmss-xmss-leaf.pem xmssmt-xmssmt-leaf.pem
#       the issue 5040 set: self-signed roots keyed and signed with the
#       stateful hash-based signatures (HSS/LMS, XMSS, XMSS^MT) and the
#       pre-hash forms (HashSLH-DSA, HashML-DSA), an ECDSA P-384 control
#       root, an ML-DSA-65 leaf under each root, and a leaf keyed and
#       signed with the root's own scheme for the three stateful schemes.
#       Roots are notBefore 2026-12-10, notAfter 2040-06-30; leaves notAfter
#       2032-12-31. OpenSSL issues none of these algorithms, so the
#       Bouncy Castle generator issues them (see below).
#   generated/network_security_config.xml   Android SPKI pin of intA
#   report-2-rootfs.json report-2-certs.json   trustinspector report-2 fixtures
#   report-1-rootfs.json                        trustinspector report-1 fixture
#   report-stateful-certs.json                  trustinspector report over the
#       issue 5040 certificates
#
# Private keys are generated in a temporary directory that is deleted on
# exit; nothing secret is ever written into the repository.
#
# Every run generates fresh key material, so a regenerated certificate
# never matches a committed one byte for byte. The tests that pin a digest
# (an SPKI SHA-256, a certificate hash) read the committed fixtures.
# Regenerate when the shape of the set changes, and commit the new
# fixtures in full.
#
# Needs openssl >= 3.5 (ML-DSA/SLH-DSA/ML-KEM), keytool, and a JDK (javac
# and java) with the Bouncy Castle jdk18on jars for the issue 5040
# certificates. Set TRUSTINSPECTOR_R1 / TRUSTINSPECTOR_R2 /
# TRUSTINSPECTOR_STATEFUL to rebuilt trustinspector binaries to refresh the
# JSON fixtures; without them the certificate fixtures are still
# regenerated and the JSON capture step prints a notice.
set -euo pipefail
out=$(cd "$(dirname "$0")" && pwd)
gen="$out/generated"
mkdir -p "$gen"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

openssl_bin=${OPENSSL_BIN:-openssl}

ca() { # ca <name> <subject>
  "$openssl_bin" req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/$1.key" -out "$gen/$1.crt" -days 3650 \
    -subj "$2" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
ca rootA "/O=Demo Trust/CN=Demo Root A"
ca rootB "/O=Other Trust/CN=Demo Root B"

"$openssl_bin" genrsa -out "$tmp/int.key" 2048 2>/dev/null
"$openssl_bin" req -new -key "$tmp/int.key" -subj "/O=Shady CA/CN=Shady Issuing CA 1" -out "$tmp/int.csr"
cat > "$tmp/int.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
authorityInfoAccess=caIssuers;URI:http://example.invalid/root.crt
crlDistributionPoints=URI:http://example.invalid/root.crl
EOF
"$openssl_bin" x509 -req -in "$tmp/int.csr" -CA "$gen/rootA.crt" -CAkey "$tmp/rootA.key" -CAserial "$tmp/rootA.srl" -CAcreateserial \
  -days 1825 -extfile "$tmp/int.ext" -out "$gen/intA.crt" 2>/dev/null
"$openssl_bin" x509 -req -in "$tmp/int.csr" -CA "$gen/rootB.crt" -CAkey "$tmp/rootB.key" -CAserial "$tmp/rootB.srl" -CAcreateserial \
  -days 1825 -extfile "$tmp/int.ext" -out "$gen/intB.crt" 2>/dev/null

"$openssl_bin" req -new -newkey rsa:2048 -nodes -keyout "$tmp/leaf.key" -subj "/CN=api.example.test" \
  -out "$tmp/leaf.csr" 2>/dev/null
cat > "$tmp/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:api.example.test
authorityKeyIdentifier=keyid
EOF
"$openssl_bin" x509 -req -in "$tmp/leaf.csr" -CA "$gen/intA.crt" -CAkey "$tmp/int.key" -CAserial "$tmp/int.srl" -CAcreateserial \
  -days 90 -extfile "$tmp/leaf.ext" -out "$gen/leaf.crt" 2>/dev/null

cat "$gen/rootA.crt" "$gen/rootB.crt" "$gen/intA.crt" > "$gen/ca-certificates.crt"
cat "$gen/rootA.crt" "$gen/intA.crt" "$gen/intB.crt" > "$gen/twins-bundle.crt"
cat "$gen/leaf.crt" "$gen/intA.crt" > "$gen/fullchain.pem"

# keytool writes the JDK trusted-certificate attribute that real cacerts
# carry (and go-pkcs12's DecodeTrustStore requires); openssl -nokeys does not.
if command -v keytool >/dev/null 2>&1; then
  rm -f "$gen/cacerts.p12"
  keytool -importcert -noprompt -storetype PKCS12 -keystore "$gen/cacerts.p12" -storepass changeit \
    -alias shady-int -file "$gen/intB.crt" >/dev/null
else
  echo "keytool not found: skipping cacerts.p12 (tests that need it skip too)" >&2
fi

spki_b64() { "$openssl_bin" x509 -in "$1" -noout -pubkey | "$openssl_bin" pkey -pubin -outform DER | "$openssl_bin" dgst -sha256 -binary | base64; }
cat > "$gen/tls-secret.yaml" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: api-tls
type: kubernetes.io/tls
data:
  tls.crt: $(cat "$gen/leaf.crt" "$gen/intA.crt" | base64 | tr -d '\n')
EOF
cat > "$gen/network_security_config.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.test</domain>
    <pin-set>
      <pin digest="SHA-256">$(spki_b64 "$gen/intA.crt")</pin>
    </pin-set>
  </domain-config>
</network-security-config>
EOF

# Post-quantum set, mirroring safer-exec go/internal/tlsobserve/testdata/pqc/gen.sh.
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ca.ext
printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:pq.observe.test\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > leaf.ext
pq_root() {
  "$openssl_bin" genpkey -algorithm "$1" -out "$tmp/$3.key" ${4:+-pkeyopt "$4"}
  "$openssl_bin" req -x509 -new -key "$tmp/$3.key" -subj "/CN=$2" -days 3650 ${5:-} \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$gen/$3.pem"
}
pq_issue() {
  "$openssl_bin" genpkey -algorithm "$1" -out "$tmp/$3.key" ${6:+-pkeyopt "$6"}
  "$openssl_bin" req -new -key "$tmp/$3.key" -subj "/CN=$2" -out "$tmp/$3.csr"
  "$openssl_bin" x509 -req -in "$tmp/$3.csr" -CA "$gen/$4.pem" -CAkey "$tmp/$4.key" -set_serial "0x$("$openssl_bin" rand -hex 8)" \
    -days 825 -extfile "$5" -out "$gen/$3.pem"
}
pq_root ML-DSA-65 "PQ Test Root ML-DSA-65" mldsa65-root
pq_issue ML-DSA-44 "PQ Test Issuing ML-DSA-44" mldsa44-int mldsa65-root ca.ext
pq_issue EC "pq.observe.test" ecdsa-leaf mldsa44-int leaf.ext ec_paramgen_curve:P-256
"$openssl_bin" genpkey -algorithm ML-KEM-768 -out "$tmp/kem.key"
"$openssl_bin" pkey -in "$tmp/kem.key" -pubout -out "$tmp/kem.pub"
"$openssl_bin" x509 -new -force_pubkey "$tmp/kem.pub" -subj "/CN=kem.observe.test" -CA "$gen/mldsa44-int.pem" -CAkey "$tmp/mldsa44-int.key" \
  -set_serial "0x$("$openssl_bin" rand -hex 8)" -days 825 -extfile leaf.ext -out "$gen/mlkem768-leaf.pem"
pq_root SLH-DSA-SHA2-128s "PQ Test Root SLH-DSA-SHA2-128s" slhdsa-root
pq_root RSA "Legacy Test Root SHA-1" sha1-root rsa_keygen_bits:2048 -sha1

# The secp256k1 curve certificates of issue 5016, with the issue's own
# commands: a secp256k1 certificate whose key Go's crypto/x509 refuses, the
# P-256 twin, and a P-256 certificate whose only key usage is keyAgreement.
"$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out secp256k1.key
"$openssl_bin" req -new -x509 -key secp256k1.key -subj /CN=lab -days 7305 \
  -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning -out "$gen/secp256k1.crt"
"$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out prime256v1.key
"$openssl_bin" req -new -x509 -key prime256v1.key -subj /CN=lab2 -days 7305 \
  -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning -out "$gen/prime256v1.crt"
"$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out prime256v1-ka.key
"$openssl_bin" req -new -x509 -key prime256v1-ka.key -subj /CN=ka -days 7305 \
  -addext keyUsage=critical,keyAgreement -addext extendedKeyUsage=serverAuth -out "$gen/prime256v1-ka.crt"

# The self-signed composite root of issue 4983: an ML-DSA root whose key and
# signature OIDs carry the RFC 10073 composite identifier
# 1.3.6.1.5.5.7.6.46, which no signing tool issues. The composite OID is one
# content byte shorter than ML-DSA-65's, so the patch replaces all three OID
# TLVs (the tbs signature algorithm, the SPKI algorithm identifier and the
# outer signature algorithm) and re-encodes the length of every element
# that encloses one. The root carries the same 7305-day validity as the
# other fixtures, so the expiry rules stay quiet for twenty years.
"$openssl_bin" genpkey -algorithm ML-DSA-65 -out mldsa-root.key
"$openssl_bin" req -new -x509 -key mldsa-root.key -subj /CN=composite-lab -days 7305 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -addext subjectKeyIdentifier=hash -addext authorityKeyIdentifier=keyid -out "$tmp/mldsa-pure.crt"
python3 - "$tmp/mldsa-pure.crt" "$gen/composite-root.crt" <<'PYEOF'
import base64, sys

# Replace the ML-DSA-65 OID with the RFC 10073 composite OID
# 1.3.6.1.5.5.7.6.46, which is one content byte shorter, and re-encode the
# length of every element. Constructed elements are walked; the content of a
# primitive element (a signature, a public key) is opaque.
OLD = bytes.fromhex("0609608648016503040312")
NEW = bytes.fromhex("06082b0601050507062e")

def read_element(data, cursor):
    tag = data[cursor]
    second = data[cursor + 1]
    if second < 0x80:
        return tag, cursor + 2, cursor + 2 + second
    if second == 0x81:
        return tag, cursor + 3, cursor + 3 + data[cursor + 2]
    if second == 0x82:
        length = int.from_bytes(data[cursor + 2 : cursor + 4], "big")
        return tag, cursor + 4, cursor + 4 + length
    raise ValueError("unsupported DER length form")

def rewrite(data):
    if data[: len(OLD)] == OLD:
        return NEW + rewrite(data[len(OLD) :])
    if not data:
        return data
    tag, body, end = read_element(data, 0)
    if not tag & 0x20:  # primitive: the content is opaque
        return data[:end] + rewrite(data[end:])
    out = bytearray()
    cursor = body
    while cursor < end:
        _, inner_body, inner_end = read_element(data, cursor)
        out += rewrite(data[cursor:inner_end])
        cursor = inner_end
    length = len(out)
    if body == 2:
        head = bytes([tag, length])
    elif body == 3:
        head = bytes([tag, 0x81, length])
    else:
        head = bytes([tag, 0x82]) + length.to_bytes(2, "big")
    return head + out + rewrite(data[end:])

pem = open(sys.argv[1]).read()
der = base64.b64decode(
    "".join(line for line in pem.splitlines() if not line.startswith("-----"))
)
patched = rewrite(der)
b = base64.encodebytes(patched).decode().replace("\n", "")
lines = [b[at : at + 64] for at in range(0, len(b), 64)]
open(sys.argv[2], "w").write(
    "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
)
PYEOF

# The three chains of issue 4977: chain A is P-256 at every level, chain B
# puts a P-256 intermediate under a P-384 root and signs an RSA leaf, and
# chain C is the control, with P-384 CAs and a P-256 leaf (Chrome distrusts
# CA keys, not leaf keys). The CNs match the issue's reproducer.
printf 'basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > p256-ca.ext
p256_root() { # p256_root <file> <curve> <cn>
  "$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:$2 -out $1.key
  "$openssl_bin" req -x509 -new -key $1.key -subj "/CN=$3" -days 7305 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$gen/$1.pem"
}
p256_issue() { # p256_issue <file> <issuer-file> <days> <ext> <cn> <genpkey-args...>
  n=$1 i=$2 d=$3 e=$4 cn=$5; shift 5
  "$openssl_bin" genpkey "$@" -out $n.key
  "$openssl_bin" req -new -key $n.key -subj "/CN=$cn" -out $n.csr
  "$openssl_bin" x509 -req -in $n.csr -CA "$gen/$i.pem" -CAkey $i.key -days $d -extfile $e -out "$gen/$n.pem"
}
p256_int() { p256_issue $1 $3 7305 p256-ca.ext "$4" -algorithm EC -pkeyopt ec_paramgen_curve:$2; }
p256_leaf() {
  n=$1 i=$2 cn=$3; shift 3
  printf 'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nauthorityKeyIdentifier=keyid\n' $cn > $n.ext
  p256_issue $n $i 7305 $n.ext $cn "$@"
}
p256_root p256-rootA P-256 "Repro P-256 Root A"
p256_int p256-intA P-256 p256-rootA "Repro P-256 Intermediate A"
p256_leaf p256-leafA p256-intA shop.example.test -algorithm EC -pkeyopt ec_paramgen_curve:P-256
p256_root p256-rootB P-384 "Repro P-384 Root B"
p256_int p256-intB P-256 p256-rootB "Repro P-256 Intermediate B"
p256_leaf p256-leafB p256-intB api.example.test -algorithm RSA -pkeyopt rsa_keygen_bits:2048
p256_int p256-intC P-384 p256-rootB "Repro P-384 Intermediate C"
p256_leaf p256-leafC p256-intC ok.example.test -algorithm EC -pkeyopt ec_paramgen_curve:P-256
cat "$gen/p256-leafA.pem" "$gen/p256-intA.pem" > "$gen/p256-chainA.pem"
cat "$gen/p256-leafB.pem" "$gen/p256-intB.pem" > "$gen/p256-chainB.pem"
cat "$gen/p256-leafC.pem" "$gen/p256-intC.pem" > "$gen/p256-chainC.pem"

# The issue 5040 certificates: the stateful hash-based signatures HSS/LMS,
# XMSS and XMSS^MT and the pre-hash forms HashSLH-DSA and HashML-DSA, which
# no OpenSSL release signs. GenStatefulPqCerts.java issues them with
# Bouncy Castle through the JCA (LMS, ML-DSA, SLH-DSA and their pre-hash
# forms) and the lightweight XMSS API, laying the XMSS and XMSS^MT public
# keys out the way RFC 9802 section 5 requires. It verifies every signature
# with the issuer's public key parsed back from the SubjectPublicKeyInfo
# encoding, and checks that each stateful signature carries the next
# unused one-time index, before writing the file. The jars are read from
# $BC_VERSION in the local Maven repository, or from the BC_CP classpath;
# see the README.
BC_VERSION=${BC_VERSION:-1.85}
if [ -z "${BC_CP:-}" ]; then
  bc_jar() { printf '%s\n' "$HOME/.m2/repository/org/bouncycastle/$1-jdk18on/$BC_VERSION/$1-jdk18on-$BC_VERSION.jar"; }
  BC_CP="$(bc_jar bcprov):$(bc_jar bcpkix):$(bc_jar bcutil)"
fi
bc_jars_readable() {
  local IFS=: jar
  for jar in $BC_CP; do [ -r "$jar" ] || return 1; done
  return 0
}
if command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1 && bc_jars_readable; then
  mkdir -p "$tmp/classes"
  javac -cp "$BC_CP" -d "$tmp/classes" "$out/GenStatefulPqCerts.java"
  java -cp "$BC_CP:$tmp/classes" GenStatefulPqCerts "$gen"
else
  echo "javac or the Bouncy Castle $BC_VERSION jars not found: keeping the committed issue 5040 certificates" >&2
  echo "fetch the jars with: mvn org.apache.maven.plugins:maven-dependency-plugin:3.9.0:get -Dartifact=org.bouncycastle:<bcprov|bcpkix|bcutil>-jdk18on:$BC_VERSION" >&2
fi

# trustinspector JSON fixtures: run the real tool over a scratch rootfs that
# holds the generated fixtures, so tests can exercise report-1 and report-2
# inputs without a binary.
scratch="$tmp/rootfs"
mkdir -p "$scratch/etc/ssl/certs" "$scratch/etc/nginx/ssl" "$scratch/usr/lib/jvm/java-21/lib/security"
cp "$gen/ca-certificates.crt" "$scratch/etc/ssl/certs/ca-certificates.crt"
cp "$gen/fullchain.pem" "$scratch/etc/nginx/ssl/fullchain.pem"
cp "$tmp/leaf.key" "$scratch/etc/nginx/ssl/privkey.pem"
[ -f "$gen/cacerts.p12" ] && cp "$gen/cacerts.p12" "$scratch/usr/lib/jvm/java-21/lib/security/cacerts"
if [ -n "${TRUSTINSPECTOR_R2:-}" ] && [ -x "$TRUSTINSPECTOR_R2" ]; then
  "$TRUSTINSPECTOR_R2" rootfs "$scratch" > "$out/report-2-rootfs.json"
  "$TRUSTINSPECTOR_R2" certs --root "$scratch" \
    "$scratch/etc/ssl/certs/ca-certificates.crt" "$scratch/etc/nginx/ssl/fullchain.pem" \
    > "$out/report-2-certs.json"
else
  echo "TRUSTINSPECTOR_R2 not set: keeping the committed report-2 fixtures" >&2
fi
if [ -n "${TRUSTINSPECTOR_R1:-}" ] && [ -x "$TRUSTINSPECTOR_R1" ]; then
  "$TRUSTINSPECTOR_R1" rootfs "$scratch" > "$out/report-1-rootfs.json"
else
  echo "TRUSTINSPECTOR_R1 not set: keeping the committed report-1 fixture" >&2
fi

# The issue 5040 capture: the certs mode over the eighteen stateful and
# pre-hash certificates, so tests can exercise the trustinspector records of
# these schemes without a binary. The report is only valid for the
# certificates committed beside it. The issue 5043 certificates (sm2,
# sm3rsa) ride along.
if [ -n "${TRUSTINSPECTOR_STATEFUL:-}" ] && [ -x "$TRUSTINSPECTOR_STATEFUL" ]; then
  stateful_scratch="$tmp/stateful-rootfs"
  mkdir -p "$stateful_scratch/etc/ssl/certs"
  cp "$gen/hss-lms-root.pem" "$gen/xmss-root.pem" "$gen/xmssmt-root.pem" \
     "$gen/hashslhdsa-root.pem" "$gen/hashmldsa65-root.pem" "$gen/ecdsa-p384-root.pem" \
     "$gen/hss-lms-mldsa65-leaf.pem" "$gen/xmss-mldsa65-leaf.pem" "$gen/xmssmt-mldsa65-leaf.pem" \
     "$gen/hashslhdsa-mldsa65-leaf.pem" "$gen/hashmldsa65-mldsa65-leaf.pem" \
     "$gen/ecdsa-p384-mldsa65-leaf.pem" "$gen/lms-lms-leaf.pem" "$gen/xmss-xmss-leaf.pem" \
     "$gen/xmssmt-xmssmt-leaf.pem" "$gen/sm2-root.pem" "$gen/sm2-leaf.pem" \
     "$gen/sm3rsa-root.pem" "$stateful_scratch/etc/ssl/certs/"
  (
    cd "$stateful_scratch/etc/ssl/certs"
    "$TRUSTINSPECTOR_STATEFUL" certs --root "$stateful_scratch" \
      hss-lms-root.pem xmss-root.pem xmssmt-root.pem hashslhdsa-root.pem \
      hashmldsa65-root.pem ecdsa-p384-root.pem hss-lms-mldsa65-leaf.pem \
      xmss-mldsa65-leaf.pem xmssmt-mldsa65-leaf.pem hashslhdsa-mldsa65-leaf.pem \
      hashmldsa65-mldsa65-leaf.pem ecdsa-p384-mldsa65-leaf.pem lms-lms-leaf.pem \
      xmss-xmss-leaf.pem xmssmt-xmssmt-leaf.pem sm2-root.pem sm2-leaf.pem \
      sm3rsa-root.pem > "$out/report-stateful-certs.json"
  )
else
  echo "TRUSTINSPECTOR_STATEFUL not set: keeping the committed report-stateful fixture" >&2
fi

echo "wrote $gen"
