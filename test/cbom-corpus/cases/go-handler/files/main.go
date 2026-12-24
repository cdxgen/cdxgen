package main

import (
	"crypto/sha256"
	"io"
	"log"
	"net/http"
)

func fingerprint(payload []byte) [32]byte {
	return sha256.Sum256(payload)
}

func digestUpload(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	sum := fingerprint(body)
	_, _ = w.Write(sum[:])
}

func main() {
	http.HandleFunc("/digest", digestUpload)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
