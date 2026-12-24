// Writes the fixtures of test/data/ssh-mldsa with golang.org/x/crypto/ssh.
// Every key comes from a fixed seed, so the files are the same on every run
// (the certificate signature aside), and no private key is written. Run it
// from this directory with `go run . ..`.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func seed(label string) []byte {
	sum := sha256.Sum256([]byte("cdxgen ssh fixture " + label))
	return sum[:]
}

func mldsaKey(params mldsa.Parameters, label string) *mldsa.PrivateKey {
	return must(mldsa.NewPrivateKey(params, seed(label)))
}

func sshKey(public crypto.PublicKey) ssh.PublicKey {
	return must(ssh.NewPublicKey(public))
}

// "type base64" without the newline MarshalAuthorizedKey appends.
func line(key ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

// The hashed host field of known_hosts: |1|salt|HMAC-SHA1(salt, host).
func hashed(host string) (field, salt, digest string) {
	saltBytes := seed("salt " + host)[:sha1.Size]
	mac := hmac.New(sha1.New, saltBytes)
	mac.Write([]byte(host))
	salt = base64.StdEncoding.EncodeToString(saltBytes)
	digest = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return "|1|" + salt + "|" + digest, salt, digest
}

func main() {
	out := os.Args[1]
	write := func(name, content string) {
		path := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			log.Fatal(err)
		}
	}

	host44 := mldsaKey(mldsa.MLDSA44(), "host mldsa44")
	user65 := mldsaKey(mldsa.MLDSA65(), "user mldsa65")
	ca87 := mldsaKey(mldsa.MLDSA87(), "ca mldsa87")
	composite := must(ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519,
		append(seed("composite mldsa"), seed("composite ed25519")...)))
	compositeKey := sshKey(composite.Public())
	mldsa44 := sshKey(host44.Public())
	mldsa65 := sshKey(user65.Public())
	mldsa87 := sshKey(ca87.Public())
	edKey := sshKey(ed25519.NewKeyFromSeed(seed("ed25519")).Public())
	// A deterministic ECDSA key: the scalar is the seed.
	ecPrivate := must(ecdsa.ParseRawPrivateKey(elliptic.P256(), seed("ecdsa")))
	ecKey := sshKey(ecPrivate.Public())

	// The host names, addresses, salts, digests and comments that must never
	// reach a BOM.
	secrets := []string{
		"plain.hosts.example.test", "192.0.2.77", "2001:db8::77",
		"bastion.hosts.example.test", "2222", "hashed.hosts.example.test",
		"ca.hosts.example.test", "revoked.hosts.example.test",
		"system.hosts.example.test", "wildcard.hosts.example.test",
		"comment-host-marker", "comment-user-marker", "options.hosts.example.test",
	}
	hashedField, salt, digest := hashed("hashed.hosts.example.test")
	secrets = append(secrets, salt, digest)

	write("rootfs/etc/ssh/ssh_host_mldsa44_ed25519_key.pub",
		line(compositeKey)+" root@comment-host-marker\n")
	write("rootfs/root/.ssh/authorized_keys",
		"# operator key\n\n"+
			"from=\"options.hosts.example.test\",no-pty "+line(mldsa65)+" alice@comment-user-marker\n")
	write("rootfs/home/builder/.ssh/known_hosts",
		"# hosts seen by the build account\n\n"+
			"plain.hosts.example.test,192.0.2.77,2001:db8::77 "+line(mldsa44)+" comment-host-marker\n"+
			hashedField+" "+line(compositeKey)+"\n"+
			"[bastion.hosts.example.test]:2222 "+line(edKey)+"\n"+
			"@revoked revoked.hosts.example.test "+line(ecKey)+"\n")
	write("rootfs/etc/ssh/ssh_known_hosts",
		"@cert-authority *.wildcard.hosts.example.test,ca.hosts.example.test "+line(mldsa87)+"\n"+
			"system.hosts.example.test "+line(compositeKey)+"\n")

	// The same ML-DSA key in a SubjectPublicKeyInfo file and a certificate.
	spki := must(x509.MarshalPKIXPublicKey(host44.Public()))
	write("same-key/mldsa44.spki.pem",
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ssh mldsa fixture"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	certificate := must(x509.CreateCertificate(rand.Reader, template, template, host44.Public(), host44))
	write("same-key/mldsa44.crt",
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})))

	// What x/crypto reads back, for the labels of the tests.
	type keyFacts struct {
		Type       string `json:"type"`
		Line       string `json:"line"`
		BlobSha256 string `json:"blobSha256"`
		SpkiSha256 string `json:"spkiSha256,omitempty"`
	}
	facts := map[string]keyFacts{}
	for name, entry := range map[string]struct {
		key    ssh.PublicKey
		public crypto.PublicKey
	}{
		"mldsa44":   {mldsa44, host44.Public()},
		"mldsa65":   {mldsa65, user65.Public()},
		"mldsa87":   {mldsa87, ca87.Public()},
		"composite": {compositeKey, nil},
		"ed25519":   {edKey, edKey.(ssh.CryptoPublicKey).CryptoPublicKey()},
		"ecdsa":     {ecKey, ecPrivate.Public()},
	} {
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line(entry.key)))
		if err != nil {
			log.Fatal(name, err)
		}
		fact := keyFacts{
			Type:       parsed.Type(),
			Line:       line(parsed),
			BlobSha256: fmt.Sprintf("%x", sha256.Sum256(parsed.Marshal())),
		}
		if entry.public != nil {
			der := must(x509.MarshalPKIXPublicKey(entry.public))
			fact.SpkiSha256 = fmt.Sprintf("%x", sha256.Sum256(der))
		}
		facts[name] = fact
	}
	write("facts.json", string(must(json.MarshalIndent(map[string]any{
		"keys": facts, "secrets": secrets,
	}, "", "  ")))+"\n")
}
