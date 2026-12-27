package main

import (
	"strings"
	"testing"
)

func TestEnvelopeOnlyStdin(t *testing.T) {
	const payload = `{"envelope":{"id":"test","sequence":9007199254740993}}`
	env, content, err := readDelivery("-", "", strings.NewReader(payload))
	if err != nil || string(env) != `{"id":"test","sequence":9007199254740993}` || content != "" {
		t.Fatal("envelope bytes changed in transit")
	}
	for _, input := range []string{`{"envelope":null}`, `{"envelope":{}}{}`, `{"envelope":{}}` + strings.Repeat(" ", 8<<20)} {
		if _, _, err := readDelivery("-", "", strings.NewReader(input)); err == nil {
			t.Fatal("accepted malformed or oversized input")
		}
	}
}
