#!/bin/sh
# Regenerates the r/ fixture tree. Run from the directory that contains this file.
set -e
R=r
rm -rf $R
mkdir -p $R/etc/ssh $R/home/u/.ssh $R/etc/apk/keys $R/keystores $R/deploy $R/etc/apt/trusted.gpg.d $R/etc/pki/rpm-gpg $R/app/.ssh $R/usr/share/keyrings $R/etc/apt/sources.list.d $R/etc/yum.repos.d
ssh-keygen -q -t rsa -b 2048 -N '' -f $R/etc/ssh/ssh_host_rsa_key
ssh-keygen -q -t ecdsa -b 384 -N '' -f $R/etc/ssh/ssh_host_ecdsa_key
ssh-keygen -q -t ed25519 -N '' -f $R/home/u/.ssh/id_ed25519
ssh-keygen -q -t ed25519 -N 'secretpass' -f $R/home/u/.ssh/id_enc_ed25519
ssh-keygen -q -t rsa -b 3072 -N '' -f $R/app/.ssh/deploy.key
ssh-keygen -q -t rsa -b 2048 -N '' -m PEM -f $R/deploy/legacy_rsa
rm -f $R/home/u/.ssh/id_enc_ed25519.pub $R/app/.ssh/deploy.key.pub $R/deploy/legacy_rsa.pub
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $R/deploy/server.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $R/deploy/ec-pkcs8.pem
openssl ecparam -name secp384r1 -genkey -noout -out $R/deploy/ec-sec1.pem
openssl genpkey -algorithm ED448 -out $R/deploy/ed448.pem
openssl genpkey -algorithm ML-DSA-65 -out $R/deploy/mldsa65.pem
openssl genpkey -algorithm ML-KEM-768 -out $R/deploy/mlkem768.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -aes256 -pass pass:x -out $R/deploy/enc-pkcs8.key
openssl pkey -in $R/deploy/server.key -outform DER -out $R/deploy/server.der
openssl genrsa -out apk.key 2048
openssl rsa -in apk.key -pubout -out $R/etc/apk/keys/probe-1.rsa.pub
rm -f apk.key
keytool -genkeypair -alias probe -keyalg RSA -keysize 2048 -dname CN=probe -validity 30 -storetype PKCS12 -keystore $R/keystores/keystore.p12 -storepass changeit -keypass changeit
keytool -genkeypair -alias probe -keyalg RSA -keysize 2048 -dname CN=probe -validity 30 -storetype PKCS12 -keystore $R/keystores/custom.pfx -storepass s3cretpw -keypass s3cretpw
keytool -genkeypair -alias probe -keyalg RSA -keysize 2048 -dname CN=probe -validity 30 -storetype JKS -keystore $R/keystores/keystore.jks -storepass changeit -keypass changeit
keytool -genseckey -alias aes -keyalg AES -keysize 256 -storetype PKCS12 -keystore $R/keystores/secret.p12 -storepass changeit
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=legacy -days 30
openssl pkcs12 -export -legacy -in c.pem -inkey k.pem -out $R/keystores/legacy-rc2.p12 -passout pass:changeit
rm -f k.pem c.pem
# All gpg commands share one GNUPGHOME; a long path breaks the agent socket on macOS.
export GNUPGHOME=$(mktemp -d /tmp/g.XXXX)
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Probe Repo <probe@example.invalid>' rsa3072 sign 1y
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Probe Ed <probe2@example.invalid>' ed25519 sign 1y
gpg --armor --export probe@example.invalid > $R/etc/apt/trusted.gpg.d/probe.asc
gpg --export probe@example.invalid > $R/etc/apt/trusted.gpg.d/probe.gpg
gpg --export probe2@example.invalid > $R/usr/share/keyrings/probe-ed-archive-keyring.gpg
unset GNUPGHOME
cp $R/etc/apt/trusted.gpg.d/probe.asc $R/etc/pki/rpm-gpg/RPM-GPG-KEY-probe
echo 'deb [signed-by=/usr/share/keyrings/probe-ed-archive-keyring.gpg] https://repo.example.invalid/ stable main' > $R/etc/apt/sources.list.d/probe.list
printf '[probe]\nname=probe\nbaseurl=https://repo.example.invalid/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-probe\n' > $R/etc/yum.repos.d/probe.repo
printf 'ID=debian\nVERSION_ID=12\n' > $R/etc/os-release
