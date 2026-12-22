package linuxpkg

import (
	"strconv"
)

// Bandwidth limits for an install or a download (0.259, the programme's
// batch 11 contract: bandwidthKBps, an integer 0..1000000 or null). The
// limit is applied where the package manager has one, and said where it
// has not: it is never silently ignored.
//
//   - APT: Acquire::http::Dl-Limit and Acquire::https::Dl-Limit, in KB/s
//     (apt.conf(5)); both, because a source may be either.
//   - DNF 4 and DNF 5: the throttle option, as an absolute rate with a k
//     suffix (dnf.conf(5)).
//   - Zypper and APK have no download rate limit of their own.
//
// 0 or null means no limit.

// MaxBandwidthKBps is the contract's upper bound.
const MaxBandwidthKBps = 1000000

// BandwidthInfo says what became of a requested limit.
type BandwidthInfo struct {
	RequestedKBps *int   `json:"requestedKBps"`
	Applied       bool   `json:"applied"`
	Note          string `json:"note,omitempty"`
}

// WithBandwidth returns c with the limit added, and what was done. The
// arguments added are literals and a decimal number; nothing from a plan
// reaches them but the integer, which is bounded here.
func WithBandwidth(pm PMKind, c Cmd, kbps *int) (Cmd, BandwidthInfo) {
	bi := BandwidthInfo{RequestedKBps: kbps}
	if kbps == nil || *kbps == 0 {
		bi.Note = "no limit requested"
		return c, bi
	}
	if *kbps < 0 || *kbps > MaxBandwidthKBps {
		bi.Note = "the requested limit is out of range; refused"
		return Cmd{}, bi
	}
	n := strconv.Itoa(*kbps)
	var pre []string
	switch pm {
	case PMApt:
		pre = []string{"-o", "Acquire::http::Dl-Limit=" + n, "-o", "Acquire::https::Dl-Limit=" + n}
	case PMDnf4, PMDnf5:
		pre = []string{"--setopt=throttle=" + n + "k"}
	default:
		bi.Note = "not supported by this package manager (" + string(pm) + "): the download runs at full speed"
		return c, bi
	}
	out, err := buildCmd(c.Tool, c.Path, append(pre, c.Args...))
	if err != nil {
		bi.Note = "the limit could not be added: " + err.Error()
		return Cmd{}, bi
	}
	out.Install, out.Timeout = c.Install, c.Timeout
	bi.Applied = true
	return out, bi
}
