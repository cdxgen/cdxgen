package main

import (
	"crypto/ecdsa"
	other "crypto/elliptic"
	"crypto/rand"
	. "crypto/rsa"
	"io"
	"os"
	"strconv"
)

const bits = 3072

// localKeys has the method names of the standard packages and uses neither.
type localKeys struct{}

func (localKeys) GenerateKey(io.Reader, int) {}

func (localKeys) CreateCertificate(io.Reader) {}

func dotImport() {
	_, _ = GenerateKey(rand.Reader, bits)
}

func aliasedCurve() {
	curve := other.P521()
	_, _ = ecdsa.GenerateKey(curve, rand.Reader)
}

func sizeFromEnvironment() {
	n, _ := strconv.Atoi(os.Getenv("RSA_BITS"))
	_, _ = GenerateKey(rand.Reader, n)
}

func curveFromEnvironment() {
	curve := other.P256()
	if os.Getenv("CURVE") != "" {
		curve = curveNamed(os.Getenv("CURVE"))
	}
	_, _ = ecdsa.GenerateKey(curve, rand.Reader)
}

func curveNamed(name string) other.Curve {
	for _, curve := range registered {
		if curve.Params().Name == name {
			return curve
		}
	}
	return nil
}

var registered []other.Curve

func local() {
	localKeys{}.GenerateKey(rand.Reader, 1024)
	localKeys{}.CreateCertificate(rand.Reader)
}

func main() {
	dotImport()
	aliasedCurve()
	sizeFromEnvironment()
	curveFromEnvironment()
	local()
}
