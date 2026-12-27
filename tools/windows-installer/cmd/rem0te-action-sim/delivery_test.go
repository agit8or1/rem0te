package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDelivery(t *testing.T) {
	input := strings.NewReader(`{"envelope":{"id":1},"content":"YWJj"}`)
	env, content, err := readDelivery("-", "", input)
	if err != nil || string(env) != `{"id":1}` || content != "YWJj" {
		t.Fatal("delivery did not round trip")
	}
	for _, data := range []string{"", "{}", `{"envelope":null}`, `{"envelope":{}}{}`, `{"envelope":{}}` + strings.Repeat(" ", 8<<20)} {
		if _, _, err := readDelivery("-", "", strings.NewReader(data)); err == nil {
			t.Fatal("accepted invalid delivery")
		}
	}
	if _, _, err := readDelivery("-", "policy", strings.NewReader(`{"envelope":{}}`)); err == nil {
		t.Fatal("accepted ambiguous delivery")
	}
}

func TestFileDelivery(t *testing.T) {
	dir := t.TempDir()
	e, c := filepath.Join(dir, "envelope"), filepath.Join(dir, "content")
	if err := os.WriteFile(e, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c, []byte("YWJj"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, content, err := readDelivery(e, c, nil)
	if err != nil || string(env) != "{}" || content != "YWJj" {
		t.Fatal("file delivery did not round trip")
	}
	env, content, err = readDelivery(e, "", nil)
	if err != nil || string(env) != "{}" || content != "" {
		t.Fatal("envelope-only file delivery failed")
	}
}

func TestSimulatorVerifier(t *testing.T) {
	const sample = "synthetic test input"
	a, err := newVerifier(sample)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newVerifier(sample)
	if err != nil || a == b || !matchesVerifier(sample, a) || matchesVerifier(sample+"!", a) ||
		matchesVerifier(sample, a[:64]) || matchesVerifier(sample, strings.Repeat("z", 96)) {
		t.Fatal("simulator verifier failed")
	}
}
