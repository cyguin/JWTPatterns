package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestCritUnknown(t *testing.T) {
	corpus := readCorpus(t, "crit_unknown")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)
	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, key))
	if err == nil {
		writeResult(t, "crit_unknown", "VULNERABLE",
			"lestrrat-jwx accepted token with crit header without rejecting unknown critical extensions",
			"crit_unknown_test.go")
	} else {
		writeResult(t, "crit_unknown", "SAFE",
			"lestrrat-jwx rejected token with crit header: "+err.Error(),
			"crit_unknown_test.go")
	}
}
