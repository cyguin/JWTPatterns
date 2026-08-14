package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestEmptySignature(t *testing.T) {
	corpus := readCorpus(t, "empty_signature")
	token := corpusToken(corpus, "empty_sig_token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	_, err := jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "empty_signature", "VULNERABLE",
			"golang-jwt accepted token with empty signature", "empty_signature_test.go")
	} else {
		writeResult(t, "empty_signature", "SAFE",
			"golang-jwt rejected empty signature: "+err.Error(), "empty_signature_test.go")
	}
}
