package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestAlgNone(t *testing.T) {
	corpus := readCorpus(t, "alg_none")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	_, err := jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "alg_none", "VULNERABLE",
			"golang-jwt accepted alg:none token", "alg_none_test.go")
	} else {
		writeResult(t, "alg_none", "SAFE",
			"golang-jwt rejected alg:none: "+err.Error(), "alg_none_test.go")
	}
}
