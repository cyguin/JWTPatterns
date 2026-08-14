package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestAlgNoneCaseVariants(t *testing.T) {
	corpus := readCorpus(t, "alg_none_case_variants")
	rsaPubPEM := readKey(t, "rsa_public.pem")

	key := parsePEMKey(t, rsaPubPEM)

	type entry struct {
		Alg    string `json:"alg"`
		Result string `json:"result"`
		Error  string `json:"error,omitempty"`
	}
	var results []entry
	for _, raw := range corpusTokenArray(corpus) {
		item := raw.(map[string]any)
		tok := item["token"].(string)
		alg := item["alg"].(string)

		_, err := jwt.Parse([]byte(tok), jwt.WithKey(jwa.RS256, key))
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
			fmt.Sprintf("lestrrat-jwx accepted %d/%d none case variants. Details: %s", vulnerable, len(results), string(detail)),
			"alg_none_case_variants_test.go")
	} else {
		writeResult(t, "alg_none_case_variants", "SAFE",
			fmt.Sprintf("All %d none case variants rejected.", len(results)),
			"alg_none_case_variants_test.go")
	}
}
