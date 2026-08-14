package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestAlgNone(t *testing.T) {
	corpus := readCorpus(t, "alg_none")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)

	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, key))
	if err == nil {
		writeResult(t, "alg_none", "VULNERABLE",
			"lestrrat-jwx accepted alg:none token", "alg_none_test.go")
	} else {
		writeResult(t, "alg_none", "SAFE",
			"lestrrat-jwx rejected alg:none: "+err.Error(), "alg_none_test.go")
	}
}
