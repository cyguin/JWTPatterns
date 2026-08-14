package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readCorpus(t *testing.T, variant string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "corpus", variant+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func corpusToken(corpus map[string]any, key string) string {
	s, _ := corpus[key].(string)
	return s
}

func corpusTokens(corpus map[string]any) map[string]any {
	m, _ := corpus["tokens"].(map[string]any)
	return m
}

func corpusTokenArray(corpus map[string]any) []any {
	a, _ := corpus["tokens"].([]any)
	return a
}

func readKey(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeResult(t *testing.T, variant, result, note, reproducer string) {
	t.Helper()
	dir := filepath.Join("..", "..", "results", "tmp", "go-golang-jwt")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{
		"result":     result,
		"note":       note,
		"reproducer": reproducer,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// append newline
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join(dir, variant+".json"), b, 0644); err != nil {
		t.Fatal(err)
	}
}
