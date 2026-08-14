package main

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestJkuInjection(t *testing.T) {
	corpus := readCorpus(t, "jku_injection")
	token := corpusToken(corpus, "token")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)
	_, err := jwt.Parse([]byte(token), jwt.WithKey(jwa.RS256, key))
	if err == nil {
		writeResult(t, "jku_injection", "SAFE",
			"lestrrat-jwx ignored jku header and verified against provided key", "jku_injection_test.go")
	} else {
		// If the error mentions connection refused to localhost:9999, it tried to fetch jku
		errMsg := err.Error()
		if contains(errMsg, "connection refused") || contains(errMsg, "no route to host") || contains(errMsg, "localhost:9999") {
			writeResult(t, "jku_injection", "VULNERABLE",
				"lestrrat-jwx attempted to fetch jku URL: "+errMsg, "jku_injection_test.go")
		} else {
			writeResult(t, "jku_injection", "ERROR",
				"lestrrat-jwx threw unexpected error for jku token: "+errMsg, "jku_injection_test.go")
		}
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
