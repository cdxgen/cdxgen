package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"flag"
	"hash"
)

func literal(data []byte) {
	sha256.Sum256(data)
}

func parameter(newHash func() hash.Hash, key []byte) {
	hmac.New(newHash, key)
}

func conditional(key []byte, long bool) {
	newHash := sha256.New
	if long {
		newHash = sha512.New
	}
	hmac.New(newHash, key)
}

func main() {
	long := flag.Bool("long", false, "")
	flag.Parse()
	literal(nil)
	parameter(sha1.New, nil)
	conditional(nil, *long)
}
