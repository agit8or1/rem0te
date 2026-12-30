package main

// rem0te-action-sim metric-buffer (0.288, agent.offline-metric-buffer):
// the signed agent's offline metric buffer, with the agent's own code
// (internal/metricbuf.Main, which rem0te-agent.exe metric-buffer runs), for
// apps/api/scripts/e2e-metric-buffer.mjs.
//
//	rem0te-action-sim metric-buffer -state DIR [-now RFC3339] push|pending|ack ...
//
// -state is the agent's state directory (C:\ProgramData\Rem0te on Windows);
// -now is this computer's clock, so a test can make readings an hour apart
// in a second, or give the computer a clock that is wrong.

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/metricbuf"
)

func metricBufferMain(args []string) int {
	fs := flag.NewFlagSet("metric-buffer", flag.ContinueOnError)
	state := fs.String("state", "", "the agent's state directory")
	at := fs.String("now", "", "this computer's clock (RFC 3339); the real clock when absent")
	if err := fs.Parse(args); err != nil || *state == "" {
		fmt.Fprintln(os.Stderr, "usage: rem0te-action-sim metric-buffer -state DIR [-now RFC3339] push|pending|ack ...")
		return 2
	}
	now := time.Now
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			fmt.Fprintln(os.Stderr, "-now is not RFC 3339")
			return 2
		}
		now = func() time.Time { return t }
	}
	return metricbuf.Main(fs.Args(), *state, os.Stdout, now)
}
