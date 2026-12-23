#!/usr/bin/env bash
# Writes the certificates of the classical key types with ssh-keygen -s, their
# public keys, a KRL and the ssh-keygen -L listing the tests take their labels
# from. Every private key is made in a temporary directory and deleted. Run it
# from this directory, then `go run .` for the files x/crypto writes.
set -euo pipefail
out=$(cd .. && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$out/certs" "$out/ca" "$out/rootfs/etc/ssh" "$out/rootfs/etc/pki/hostcerts" \
  "$out/rootfs/root/.ssh" "$out/rootfs/home/dev/.ssh"

keygen() { # name type [bits]
  ssh-keygen -q -t "$2" ${3:+-b "$3"} -N '' -C "comment-$1-marker" -f "$work/$1"
}
for ca in ed25519 rsa:rsa:3072 p256:ecdsa:256 p384:ecdsa:384 p521:ecdsa:521 dsa; do
  IFS=: read -r name type bits <<<"$ca"
  keygen "ca-$name" "${type:-$name}" "$bits"
  cp "$work/ca-$name.pub" "$out/ca/$name.pub"
done

sign() { # certificate-name key-type ca serial [ssh-keygen options...]
  local name=$1 type=$2 ca=$3 serial=$4 bits=""
  shift 4
  case $type in
    rsa) bits=2048 ;;
    p256) type=ecdsa bits=256 ;;
    p384) type=ecdsa bits=384 ;;
    p521) type=ecdsa bits=521 ;;
  esac
  keygen "$name" "$type" "$bits"
  ssh-keygen -q -s "$work/ca-$ca" -I "keyid-sentinel-$name" \
    -n "principal-sentinel-$name,bastion.principal-sentinel.example.test" \
    -z "$serial" "$@" "$work/$name.pub"
  cp "$work/$name-cert.pub" "$work/$name.pub" "$out/certs/"
}

sign user-valid ed25519 ed25519 424200001 -V 20260101:20990101 \
  -O force-command=/usr/bin/forced-sentinel \
  -O source-address=203.0.113.77/32 \
  -O extension:sentinel-extension@example.test=extension-sentinel-value
sign user-expired ed25519 ed25519 424200002 -V 20200101:20210101
sign user-future ed25519 ed25519 424200003 -V 20980101:20990101
sign user-forever ed25519 ed25519 424200004
sign user-from-only ed25519 ed25519 424200005 -V 20260101:forever
sign user-until-only ed25519 ed25519 424200006 -V always:20990101
sign host-forever ed25519 ed25519 424200007 -h
sign rsa-sha512 rsa rsa 424200008 -V 20260101:20990101
sign rsa-sha256 rsa rsa 424200009 -t rsa-sha2-256 -V 20260101:20990101
sign rsa-sha1 rsa rsa 424200010 -t ssh-rsa -V 20260101:20990101
sign ecdsa-p256 p256 p256 424200011 -V 20260101:20990101
sign ecdsa-p384 p384 p384 424200012 -V 20260101:20990101
sign ecdsa-p521 p521 p521 424200013 -V 20260101:20990101
sign dsa-user dsa dsa 424200014 -V 20260101:20990101

# A host certificate where sshd_config points, and one under its usual name.
cp "$out/certs/host-forever-cert.pub" "$out/rootfs/etc/ssh/ssh_host_ed25519_key-cert.pub"
cp "$out/certs/host-forever.pub" "$out/rootfs/etc/ssh/ssh_host_ed25519_key.pub"
cp "$out/certs/ecdsa-p256-cert.pub" "$out/rootfs/etc/pki/hostcerts/web01"
printf '%s\n' 'HostCertificate /etc/pki/hostcerts/web01' \
  'RevokedKeys /etc/ssh/revoked_keys' >"$out/rootfs/etc/ssh/sshd_config"
ssh-keygen -q -k -f "$out/rootfs/etc/ssh/revoked_keys" \
  -s "$work/ca-ed25519.pub" "$out/certs/user-valid-cert.pub" "$out/certs/user-expired.pub"
printf '%s\n' \
  "@cert-authority *.principal-sentinel.example.test $(cat "$out/ca/ed25519.pub")" \
  "web.principal-sentinel.example.test $(cat "$out/certs/user-until-only-cert.pub")" \
  >"$out/rootfs/etc/ssh/ssh_known_hosts"
cat "$out/certs/user-expired-cert.pub" >"$out/rootfs/root/.ssh/authorized_keys"

# The labels: what ssh-keygen reads out of every certificate.
(cd "$out" && for file in certs/*-cert.pub; do TZ=UTC ssh-keygen -L -f "$file"; done) >"$out/ssh-keygen-L.txt"
(cd "$out" && for file in ca/*.pub certs/*[!t].pub; do ssh-keygen -l -f "$file" | awk -v f="$file" '{print f, $2}'; done) >"$out/fingerprints.txt"
