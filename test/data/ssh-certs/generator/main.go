// Writes the files of test/data/ssh-certs that ssh-keygen 9.9 cannot: the
// certificates of the ML-DSA, composite and security-key types, and the
// private key files. Run it from this directory after generate.sh with
// `go run .`.
//
// Every key is a throwaway made from a fixed seed or made on the spot for
// this fixture, and none is used anywhere else.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

const passphrase = "fixture-passphrase"

var out = ".."

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func seed(label string) []byte {
	sum := sha256.Sum256([]byte("cdxgen ssh certificate fixture " + label))
	return sum[:]
}

func line(key ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

func write(name string, content []byte) {
	path := filepath.Join(out, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		log.Fatal(err)
	}
}

func str(value []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...)
}

func join(parts ...[]byte) []byte {
	var all []byte
	for _, part := range parts {
		all = append(all, part...)
	}
	return all
}

// A security key has no private key to hold, so its signatures are made here
// with an ordinary key in the form a FIDO token writes (PROTOCOL.u2f).
type securityKey struct {
	public      ssh.PublicKey
	application string
	signer      crypto.Signer
}

func (key securityKey) PublicKey() ssh.PublicKey { return key.public }

func (key securityKey) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	application := sha256.Sum256([]byte(key.application))
	message := sha256.Sum256(data)
	trailer := []byte{1, 0, 0, 0, 7}
	signed := join(application[:], trailer, message[:])
	signature := &ssh.Signature{Format: key.public.Type(), Rest: trailer}
	switch private := key.signer.(type) {
	case ed25519.PrivateKey:
		signature.Blob = ed25519.Sign(private, signed)
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			return nil, err
		}
		signature.Blob = ssh.Marshal(struct{ R, S *big.Int }{r, s})
	}
	return signature, nil
}

const skApplication = "ssh:application-sentinel.example.test"

func certificate(key ssh.PublicKey, signer ssh.Signer, kind uint32) *ssh.Certificate {
	cert := &ssh.Certificate{
		Key:             key,
		Serial:          515100001,
		CertType:        kind,
		KeyId:           "keyid-sentinel-xcrypto",
		ValidPrincipals: []string{"principal-sentinel-xcrypto"},
		ValidAfter:      1767225600, // 2026-01-01T00:00:00Z
		ValidBefore:     4070908800, // 2099-01-01T00:00:00Z
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		log.Fatal(err)
	}
	return cert
}

// An OpenSSH private key file of a type x/crypto does not write: the public
// section is the real public key, and the private section is what the caller
// gives. PROTOCOL.key is the layout.
func handMade(public, section []byte, encrypted bool) []byte {
	cipher, kdf, options := "none", "none", []byte{}
	if encrypted {
		cipher, kdf = "aes256-ctr", "bcrypt"
		options = join(str(seed("salt")[:16]), []byte{0, 0, 0, 16})
	}
	blob := join(
		[]byte("openssh-key-v1\x00"),
		str([]byte(cipher)), str([]byte(kdf)), str(options),
		[]byte{0, 0, 0, 1}, str(public), str(section),
	)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: blob})
}

// Filler for a private section that holds no key.
func filler() []byte {
	return []byte(strings.Repeat("private-section-sentinel.", 8))
}

// The private section of an ML-DSA key. No specification defines one, so it
// follows the composite key x/crypto writes: two equal check numbers, the key
// type, the public key, the 32 byte seed of FIPS 204 and the comment, padded
// with 1, 2, 3 to the cipher block size.
func mldsaSection(keyType string, public, seed []byte, comment string) []byte {
	check := binary.BigEndian.AppendUint32(nil, 0x5eed5eed)
	section := join(check, check, str([]byte(keyType)), str(public), str(seed),
		str([]byte(comment)))
	for pad := byte(1); len(section)%8 != 0; pad++ {
		section = append(section, pad)
	}
	return section
}

type keyFacts struct {
	BlobSha256 string `json:"blobSha256"`
	SpkiSha256 string `json:"spkiSha256,omitempty"`
}

func main() {
	facts := map[string]keyFacts{}
	secrets := []string{
		"principal-sentinel", "keyid-sentinel", "extension-sentinel",
		"sentinel-extension", "forced-sentinel", "203.0.113.77",
		"application-sentinel", "private-section-sentinel", "comment-",
		passphrase,
	}

	record := func(name string, key ssh.PublicKey, public crypto.PublicKey) {
		fact := keyFacts{BlobSha256: fmt.Sprintf("%x", sha256.Sum256(key.Marshal()))}
		if public != nil {
			der := must(x509.MarshalPKIXPublicKey(public))
			fact.SpkiSha256 = fmt.Sprintf("%x", sha256.Sum256(der))
		}
		facts[name] = fact
	}

	// Private key files and their .pub files.
	pair := func(name string, key ssh.PublicKey, plain, locked []byte) {
		dir := "rootfs/home/dev/.ssh/"
		write(dir+name, plain)
		write(dir+name+".pub", []byte(line(key)+" dev@comment-private-marker\n"))
		write("encrypted/"+name, locked)
		write("encrypted/"+name+".pub", []byte(line(key)+"\n"))
	}
	marshalled := func(name string, private crypto.PrivateKey, public crypto.PublicKey) {
		signer := must(ssh.NewSignerFromKey(private))
		plain := must(ssh.MarshalPrivateKey(private, "dev@comment-private-marker"))
		locked := must(ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase)))
		pair(name, signer.PublicKey(), pem.EncodeToMemory(plain), pem.EncodeToMemory(locked))
		record(name, signer.PublicKey(), public)
		// The private numbers must never be in an output.
		for _, block := range []*pem.Block{plain} {
			encoded := base64.StdEncoding.EncodeToString(block.Bytes)
			secrets = append(secrets, encoded[len(encoded)-96:len(encoded)-32])
		}
	}
	edPrivate := ed25519.NewKeyFromSeed(seed("private ed25519"))
	marshalled("id_ed25519", edPrivate, edPrivate.Public())
	rsaPrivate := must(rsa.GenerateKey(rand.Reader, 3072))
	marshalled("id_rsa", rsaPrivate, rsaPrivate.Public())
	composite := must(ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519,
		append(seed("composite mldsa"), seed("composite ed25519")...)))
	marshalled("id_mldsa44_ed25519", composite, nil)

	handPair := func(name string, key ssh.PublicKey, public crypto.PublicKey, section []byte) {
		// An encrypted section is opaque, so it stays filler.
		pair(name, key, handMade(key.Marshal(), section, false),
			handMade(key.Marshal(), filler(), true))
		record(name, key, public)
	}
	parameters := map[string]mldsa.Parameters{
		"44": mldsa.MLDSA44(), "65": mldsa.MLDSA65(), "87": mldsa.MLDSA87(),
	}
	mldsaKeys := map[string]*mldsa.PrivateKey{}
	for _, set := range []string{"44", "65", "87"} {
		private := must(mldsa.NewPrivateKey(parameters[set], seed("private mldsa"+set)))
		mldsaKeys[set] = private
		sshKey := must(ssh.NewPublicKey(private.Public()))
		raw := private.PublicKey().Bytes()
		section := mldsaSection(sshKey.Type(), raw, private.Bytes(),
			"dev@comment-private-marker")
		handPair("id_mldsa"+set, sshKey, private.Public(), section)
		// The seed must never be in an output, in any spelling.
		encoded := base64.StdEncoding.EncodeToString(section)
		secrets = append(secrets, fmt.Sprintf("%x", private.Bytes()),
			base64.StdEncoding.EncodeToString(private.Bytes()),
			encoded[len(encoded)-96:len(encoded)-48])
	}

	skEdPrivate := ed25519.NewKeyFromSeed(seed("sk ed25519"))
	skEd := must(ssh.ParsePublicKey(join(
		str([]byte("sk-ssh-ed25519@openssh.com")),
		str(skEdPrivate.Public().(ed25519.PublicKey)),
		str([]byte(skApplication)),
	)))
	handPair("id_ed25519_sk", skEd, nil, filler())
	skEcPrivate := must(ecdsa.ParseRawPrivateKey(elliptic.P256(), seed("sk ecdsa")))
	skEc := must(ssh.ParsePublicKey(join(
		str([]byte("sk-ecdsa-sha2-nistp256@openssh.com")),
		str([]byte("nistp256")),
		str(must(skEcPrivate.PublicKey.Bytes())),
		str([]byte(skApplication)),
	)))
	handPair("id_ecdsa_sk", skEc, nil, filler())

	// Certificates of the types ssh-keygen 9.9 cannot sign.
	mldsaSigner := func(set string) ssh.Signer {
		return must(ssh.NewSignerFromKey(mldsaKeys[set]))
	}
	edCA := must(ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed("ca ed25519"))))
	compositeCA := must(ssh.NewSignerFromKey(composite))
	subject := func(set string) ssh.PublicKey { return mldsaSigner(set).PublicKey() }
	certificates := map[string]*ssh.Certificate{
		"mldsa44-by-mldsa87":   certificate(subject("44"), mldsaSigner("87"), ssh.HostCert),
		"mldsa65-by-mldsa65":   certificate(subject("65"), mldsaSigner("65"), ssh.UserCert),
		"mldsa87-by-ed25519":   certificate(subject("87"), edCA, ssh.UserCert),
		"composite-by-ed25519": certificate(compositeCA.PublicKey(), edCA, ssh.HostCert),
		"ed25519-by-composite": certificate(edCA.PublicKey(), compositeCA, ssh.UserCert),
		"sk-ed25519-by-sk-ecdsa": certificate(skEd,
			securityKey{skEc, skApplication, skEcPrivate}, ssh.UserCert),
		"sk-ecdsa-by-sk-ed25519": certificate(skEc,
			securityKey{skEd, skApplication, skEdPrivate}, ssh.UserCert),
	}
	for name, cert := range certificates {
		write("xcrypto/"+name+"-cert.pub", []byte(line(cert)+" comment-certificate-marker\n"))
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line(cert)))
		if err != nil {
			log.Fatal(name, err)
		}
		facts["cert:"+name] = keyFacts{
			BlobSha256: fmt.Sprintf("%x", sha256.Sum256(parsed.Marshal())),
		}
	}
	record("ca-ed25519", edCA.PublicKey(), edCA.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey())

	write("facts.json", append(must(json.MarshalIndent(map[string]any{
		"keys": facts, "secrets": secrets,
	}, "", "  ")), '\n'))
}
