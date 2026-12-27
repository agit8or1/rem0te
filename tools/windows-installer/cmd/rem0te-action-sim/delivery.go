package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
)

// Preserve file inputs for existing callers. In stdin mode neither the
// envelope nor the optional policy bytes need to be stored on disk.
func readDelivery(envPath, scriptPath string, input io.Reader) ([]byte, string, error) {
	if envPath != "-" {
		env, err := os.ReadFile(envPath)
		if err != nil || scriptPath == "" {
			return env, "", err
		}
		raw, err := os.ReadFile(scriptPath)
		return env, string(raw), err
	}
	if scriptPath != "" {
		return nil, "", errors.New("cannot mix stdin delivery and -script")
	}
	const maxDelivery = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxDelivery+1))
	if err != nil || len(raw) > maxDelivery {
		return nil, "", errors.New("unreadable or oversized simulator input")
	}
	var data struct {
		Envelope json.RawMessage
		Content  string
	}
	if json.Unmarshal(raw, &data) != nil || len(data.Envelope) == 0 || string(data.Envelope) == "null" {
		return nil, "", errors.New("invalid simulator delivery")
	}
	return data.Envelope, data.Content, nil
}
