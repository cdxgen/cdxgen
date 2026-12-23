// A throwaway service whose golem report the cdxgen tests read. It is never
// run.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

const caBits = 3072

func sign() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := sha256.Sum256(nil)
	_, _ = ecdsa.SignASN1(rand.Reader, key, sum[:])
}

func handleSign(w http.ResponseWriter, r *http.Request) { sign() }

func derive(password []byte) []byte {
	return pbkdf2.Key(password, []byte("salt"), 600000, 32, sha256.New)
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	_ = derive([]byte(os.Getenv("APP_PASSWORD")))
}

func issue() {
	key, _ := rsa.GenerateKey(rand.Reader, caBits)
	template := &x509.Certificate{IsCA: true}
	_, _ = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
}

func agree() {
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	_, _ = key.ECDH(key.PublicKey())
}

func wrap() { _, _ = rsa.GenerateKey(rand.Reader, 4096) }

// Nothing calls unused.
func unused() {
	_, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
}

func main() {
	issue()
	http.HandleFunc("POST /sign", handleSign)
	http.HandleFunc("/login", handleLogin)
	http.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		agree()
		wrap()
	})
	_ = http.ListenAndServe(":8080", nil)
}
