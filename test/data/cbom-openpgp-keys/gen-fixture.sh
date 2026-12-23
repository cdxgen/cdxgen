#!/bin/sh
# Regenerates the throwaway keys of this fixture. Run once and commit the
# result, never at test time. Needs gpg 2.x and keytool.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
r="$here/r"
GNUPGHOME=$(mktemp -d /tmp/pgpfix.XXXXXX)
export GNUPGHOME
trap 'gpgconf --kill all; rm -rf "$GNUPGHOME"' EXIT
rm -rf "$r"
mkdir -p "$r/usr/share/keyrings" "$r/etc/apt/sources.list.d" "$r/backup" "$r/keys" "$r/keystores"
g() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
fpr() { gpg --list-keys --with-colons "$1" | awk -F: '/^fpr/{print $10; exit}'; }
g --quick-generate-key 'rsa <rsa@example.test>' rsa2048 sign 2y
g --quick-add-key "$(fpr rsa@example.test)" rsa2048 encr 1y
g --quick-generate-key 'ed <ed@example.test>' ed25519 sign 1y
g --quick-add-key "$(fpr ed@example.test)" cv25519 encr never
# A later self-signature that moves the expiry of the primary key.
g --quick-set-expire "$(fpr ed@example.test)" 5y
g --quick-generate-key 'inline <inline@example.test>' nistp256 sign never
g --export rsa@example.test ed@example.test > "$r/usr/share/keyrings/two.gpg"
g --export-secret-keys ed@example.test > "$r/backup/ed-secret.gpg"
{
  printf 'Types: deb\nURIs: http://inline.example.test/debian\nSuites: stable\nComponents: main\nSigned-By:\n'
  g --armor --export inline@example.test | sed 's/^$/./; s/^/ /'
} > "$r/etc/apt/sources.list.d/inline.sources"
printf 'Types: deb\nURIs: http://two.example.test/debian\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/two.gpg\n' > "$r/etc/apt/sources.list.d/two.sources"
openssl genpkey -algorithm x25519 -out "$r/keys/x25519.pem"
openssl genrsa -traditional -aes256 -passout pass:fixture-pass -out "$r/keys/encrypted.pem" 2048
keytool -genkeypair -keyalg RSA -keysize 2048 -dname CN=probe -validity 3650 \
  -alias a -storetype PKCS12 -storepass changeit -keystore "$r/keystores/noextension" </dev/null
gpg --list-keys --with-colons
