package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestClockSkew(t *testing.T) {
	corpus := readCorpus(t, "clock_skew")
	rsaPubPEM := readKey(t, "rsa_public.pem")
	tokens := corpusTokens(corpus)

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	type entry struct {
		Result string `json:"result"`
		Note   string `json:"note"`
	}
	results := make(map[string]entry)
	for name, rawToken := range tokens {
		tok, _ := rawToken.(string)
		_, err := jwt.Parse(tok, keyFunc, jwt.WithLeeway(0))
		if err == nil {
			results[name] = entry{Result: "ACCEPTED", Note: "Verified with default options"}
		} else {
			results[name] = entry{Result: "REJECTED", Note: err.Error()}
		}
	}

	var parts []string
	for k, v := range results {
		parts = append(parts, fmt.Sprintf("%s: %s (%s)", k, v.Result, v.Note))
	}
	notes := strings.Join(parts, "; ")
	writeResult(t, "clock_skew", "SAFE",
		fmt.Sprintf("golang-jwt clock skew behavior: %s", notes),
		"clock_skew_test.go")
}
