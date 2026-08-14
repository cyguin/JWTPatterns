package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestAlgConfusion(t *testing.T) {
	corpus := readCorpus(t, "alg_confusion_rs256_hs256")
	forgedToken := corpusToken(corpus, "forged_token")
	rsaPubPEM := corpus["keys"].(map[string]any)["rsa_public"].(string)

	key := parsePEMKey(t, rsaPubPEM)

	// Try to verify using the forged HS256 token with the RSA key
	_, err := jwt.Parse([]byte(forgedToken), jwt.WithKey(jwa.HS256, key))
	if err == nil {
		writeResult(t, "alg_confusion_rs256_hs256", "VULNERABLE",
			"lestrrat-jwx accepted forged HS256 token with RSA public key as key", "alg_confusion_test.go")
	} else {
		writeResult(t, "alg_confusion_rs256_hs256", "SAFE",
			"lestrrat-jwx rejected algorithm confusion: "+err.Error(), "alg_confusion_test.go")
	}
}
