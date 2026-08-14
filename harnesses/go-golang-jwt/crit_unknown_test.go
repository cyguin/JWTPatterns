package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestCritUnknown(t *testing.T) {
	corpus := readCorpus(t, "crit_unknown")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	_, err := jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "crit_unknown", "VULNERABLE",
			"golang-jwt accepted token with crit header without validating critical extensions",
			"crit_unknown_test.go")
	} else {
		writeResult(t, "crit_unknown", "SAFE",
			"golang-jwt rejected token with crit header: "+err.Error(),
			"crit_unknown_test.go")
	}
}
