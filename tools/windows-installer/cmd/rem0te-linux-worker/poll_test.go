//go:build linux

package main

import (
	"bytes"
	"testing"
	"time"
)

func TestPollDelay(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want time.Duration
	}{
		{"minimum", []byte{0, 0}, 50 * time.Second},
		{"maximum", []byte{0x4e, 0x1f}, 70*time.Second - time.Millisecond},
		{"short read", []byte{1}, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pollDelay(bytes.NewReader(tc.data)); got != tc.want {
				t.Fatalf("pollDelay = %v, want %v", got, tc.want)
			}
		})
	}
}
