package main

import (
	"fmt"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestKidSqli(t *testing.T) {
	corpus := readCorpus(t, "kid_sqli")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	// Decode header without verification to capture kid
	parser := jwt.Parser{}
	parsed, _, err := parser.ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		writeResult(t, "kid_sqli", "ERROR",
			"golang-jwt could not parse token header: "+err.Error(), "kid_sqli_test.go")
		return
	}
	kid := parsed.Header["kid"]

	// Now try verification
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}
	_, err = jwt.Parse(token, keyFunc,
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "kid_sqli", "SAFE",
			fmt.Sprintf("golang-jwt verified token with kid='%v'. kid is exposed in header but not used for SQL operations.", kid),
			"kid_sqli_test.go")
	} else {
		writeResult(t, "kid_sqli", "SAFE",
			fmt.Sprintf("golang-jwt rejected kid token: %s. kid in header: '%v'", err.Error(), kid),
			"kid_sqli_test.go")
	}
}
