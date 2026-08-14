package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestJwkInjection(t *testing.T) {
	corpus := readCorpus(t, "jwk_injection")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	_, err := jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "jwk_injection", "VULNERABLE",
			"golang-jwt accepted token with embedded jwk", "jwk_injection_test.go")
	} else {
		writeResult(t, "jwk_injection", "SAFE",
			"golang-jwt rejected jwk-injected token (ignores jwk, verifies against provided key): "+err.Error(),
			"jwk_injection_test.go")
	}
}
