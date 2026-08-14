package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestJkuInjection(t *testing.T) {
	corpus := readCorpus(t, "jku_injection")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	_, err := jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "jku_injection", "SAFE",
			"golang-jwt ignored jku header and verified against provided key", "jku_injection_test.go")
	} else {
		writeResult(t, "jku_injection", "ERROR",
			"golang-jwt threw unexpected error for jku token: "+err.Error(), "jku_injection_test.go")
	}
}
