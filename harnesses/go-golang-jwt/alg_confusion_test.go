package main

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestAlgConfusion(t *testing.T) {
	corpus := readCorpus(t, "alg_confusion_rs256_hs256")
	forgedToken := corpusToken(corpus, "forged_token")

	// Return raw PEM bytes so HS256 can use them as HMAC secret.
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return []byte(corpus["keys"].(map[string]any)["rsa_public"].(string)), nil
	}

	_, err := jwt.Parse(forgedToken, keyFunc,
		jwt.WithValidMethods([]string{"HS256", "RS256"}),
		jwt.WithLeeway(0),
	)
	if err == nil {
		writeResult(t, "alg_confusion_rs256_hs256", "VULNERABLE",
			"golang-jwt accepted forged HS256 token with public key as HMAC secret", "alg_confusion_test.go")
	} else {
		writeResult(t, "alg_confusion_rs256_hs256", "SAFE",
			"golang-jwt rejected algorithm confusion: "+err.Error(), "alg_confusion_test.go")
	}
}
