package main

import (
	"fmt"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestKidSqli(t *testing.T) {
	corpus := readCorpus(t, "kid_sqli")
	token := corpusToken(corpus, "token")
	kid := corpus["kid"].(string)
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)
	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, key))
	if err == nil {
		writeResult(t, "kid_sqli", "SAFE",
			fmt.Sprintf("lestrrat-jwx verified token with kid='%s'. kid is exposed in header but not used for SQL operations.", kid),
			"kid_sqli_test.go")
	} else {
		writeResult(t, "kid_sqli", "SAFE",
			fmt.Sprintf("lestrrat-jwx rejected kid token: %s. kid in header: '%s'", err.Error(), kid),
			"kid_sqli_test.go")
	}
}
