//go:build !linux

package main

import (
	"fmt"
	"os"
)

// The Linux management worker's simulator runs on Linux only (0.256).
func linuxWorkerMain([]string) int {
	fmt.Fprintln(os.Stderr, "rem0te-action-sim linux-worker runs on Linux only")
	return 2
}
