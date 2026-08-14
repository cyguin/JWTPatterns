package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestAlgNoneCaseVariants(t *testing.T) {
	corpus := readCorpus(t, "alg_none_case_variants")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return jwt.ParseRSAPublicKeyFromPEM([]byte(rsaPubPEM))
	}

	type entry struct {
		Alg    string `json:"alg"`
		Result string `json:"result"`
		Error  string `json:"error,omitempty"`
	}
	var results []entry
	for _, raw := range corpusTokenArray(corpus) {
		item := raw.(map[string]any)
		token := item["token"].(string)
		alg := item["alg"].(string)

		_, err := jwt.Parse(token, keyFunc, jwt.WithLeeway(0))
		if err == nil {
			results = append(results, entry{Alg: alg, Result: "VULNERABLE"})
		} else {
			results = append(results, entry{Alg: alg, Result: "SAFE", Error: err.Error()})
		}
	}

	var vulnerable int
	for _, r := range results {
		if r.Result == "VULNERABLE" {
			vulnerable++
		}
	}
	detail, _ := json.Marshal(results)
	if vulnerable > 0 {
		writeResult(t, "alg_none_case_variants", "VULNERABLE",
			fmt.Sprintf("golang-jwt accepted %d/%d none case variants. Details: %s", vulnerable, len(results), string(detail)),
			"alg_none_case_variants_test.go")
	} else {
		writeResult(t, "alg_none_case_variants", "SAFE",
			fmt.Sprintf("All %d none case variants rejected.", len(results)),
			"alg_none_case_variants_test.go")
	}
}
