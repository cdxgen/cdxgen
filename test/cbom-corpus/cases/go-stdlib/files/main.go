package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"

	sha1 "corpus.test/gostdlib/sha1"
)

// The names "md5" and "RC4" in this comment are not uses.
const note = "RC4 and md5.New() are only words here"

func keys() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_, _ = mlkem.GenerateKey768()
	sha256.Sum256(nil)
	sha1.Sum(nil)
}

func main() { keys() }
