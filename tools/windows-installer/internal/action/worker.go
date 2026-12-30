package action

import (
	"regexp"
	"strings"
)

// The Linux management worker's binding (0.256, §258, linux.management-worker).
//
// The Windows agent names itself by its RustDesk ID and its enrolment
// identity (identity.go). A Linux computer enrolled headless has no RustDesk
// at all: it is named by a management ID its installer made (`rm-` and 32
// lower-case hex from /dev/urandom), never a made-up RustDesk ID. The worker
// runs the same verifier as the Windows agent (action.go, steps 1 to 8) with
// three differences, all decided here and nowhere else:
//
//   - the plan's artifact is the worker build's own TUF target
//     (linux/<arch>/rem0te-linux-worker), never windows/rem0te-agent.exe;
//   - only actions marked Linux are in its catalog, and none of them is in
//     the Windows agent's (verify refuses either way as unknown_action);
//   - the target must name this machine's endpoint id, its enrolment
//     identity (the digest of its device secret), AND exactly the identity
//     it holds: its RustDesk ID with no management ID, or its management ID
//     with no RustDesk ID. A target matching on the digest alone, the
//     endpoint alone or the management ID alone is another computer.
//
// The endpoint id is the one the portal answered this worker's first
// authenticated poll with, kept in the worker's state directory and never
// replaced by a later answer (cmd/rem0te-linux-worker). It is defence in
// depth: the digest and the management ID are this machine's own.

// Worker is set in Options only by the Linux management worker.
type Worker struct {
	// EndpointID: this computer's endpoint id, pinned at its first poll.
	EndpointID string
	// ManagementID: from /etc/rem0te-agent.conf on a headless install, ""
	// on a computer named by its RustDesk ID.
	ManagementID string
	// ArtifactTarget: this build's own TUF target (WorkerArtifacts).
	ArtifactTarget string
	// MacOS (0.310, the owner's decision of 2026-12-28): the macOS
	// management worker. Its catalog is empty: verify checks a plan's
	// signature like any other, then refuses it as unknown_action.
	MacOS bool
}

// ManagementIDRE is a management identity: `rm-` and 32 lower-case hex.
// The portal (common/management-id.ts) and the database (migration 0202)
// hold the same pattern.
var ManagementIDRE = regexp.MustCompile(`^rm-[0-9a-f]{32}$`)

var endpointIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// WorkerArtifacts are the TUF targets the worker is published as, by GOARCH.
var WorkerArtifacts = map[string]string{
	"amd64": "linux/amd64/rem0te-linux-worker",
	"arm64": "linux/arm64/rem0te-linux-worker",
}

// MacosWorkerArtifacts (0.310): the macOS management worker's TUF targets, by GOARCH.
var MacosWorkerArtifacts = map[string]string{
	"amd64": "macos/amd64/rem0te-macos-worker",
	"arm64": "macos/arm64/rem0te-macos-worker",
}

// targetRefusal decides step 4 for the worker: nil when one target names
// this machine exactly, else the refusal.
func (w *Worker) targetRefusal(ts []Target, rid, sec string, err error) *Result {
	if err != nil || !digestRE.MatchString(strings.ToLower(sec)) {
		return refuse("no_identity", "this machine cannot read its own enrolled identity")
	}
	if !endpointIDRE.MatchString(w.EndpointID) {
		return refuse("no_identity", "this worker does not yet know which computer it is (no authenticated poll has named it)")
	}
	// Exactly one name: a RustDesk ID or a management ID, never both, never neither.
	if (rid == "") == (w.ManagementID == "") || (w.ManagementID != "" && !ManagementIDRE.MatchString(w.ManagementID)) {
		return refuse("no_identity", "this machine names itself by neither a RustDesk ID nor a management ID")
	}
	for _, t := range ts {
		if t.EndpointID == w.EndpointID && t.RustdeskID == rid && t.ManagementID == w.ManagementID && strings.EqualFold(t.DeviceSecretSHA256, sec) {
			return nil
		}
	}
	return refuse("wrong_target", "this plan names a different computer")
}

// SupportedLinux is what the Linux worker reports, as "id@version": the
// Linux actions only (Supported lists the Windows agent's).
func SupportedLinux() []string {
	out := []string{}
	for _, a := range catalog {
		if a.Linux {
			out = append(out, a.ID+"@"+itoa(a.Version))
		}
	}
	return out
}
