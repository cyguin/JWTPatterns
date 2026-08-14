package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestEmptySignature(t *testing.T) {
	corpus := readCorpus(t, "empty_signature")
	token := corpusToken(corpus, "empty_sig_token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)
	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, key))
	if err == nil {
		writeResult(t, "empty_signature", "VULNERABLE",
			"lestrrat-jwx accepted token with empty signature", "empty_signature_test.go")
	} else {
		writeResult(t, "empty_signature", "SAFE",
			"lestrrat-jwx rejected empty signature: "+err.Error(), "empty_signature_test.go")
	}
}
