package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestJwkInjection(t *testing.T) {
	corpus := readCorpus(t, "jwk_injection")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	legitKey := parsePEMKey(t, rsaPubPEM)
	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, legitKey))
	if err == nil {
		writeResult(t, "jwk_injection", "VULNERABLE",
			"lestrrat-jwx accepted token with embedded jwk - may have used the jwk header instead of the provided key",
			"jwk_injection_test.go")
	} else {
		writeResult(t, "jwk_injection", "SAFE",
			"lestrrat-jwx rejected jwk-injected token (uses provided key, ignores embedded jwk): "+err.Error(),
			"jwk_injection_test.go")
	}
}
