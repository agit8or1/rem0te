package action

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
)

// The enrolment identity (0.215, §210, sec.agent-secret-rotation-approvals).
//
// A signed plan names its computer by RustDesk ID and a digest
// (Target.DeviceSecretSHA256), and so do this agent's signed scan and result
// statements. Until 0.215 the digest was always the SHA-256 of the device
// secret in heartbeat.dat, so a secret rotation (0.201) stranded every plan
// and standing approval naming the computer.
//
// The digest is now this computer's ENROLMENT identity: heartbeat.dat's
// `enrolmentSecretSha256` when a rotation carried it over, otherwise the
// SHA-256 of `agentSecret`, exactly as before. heartbeat.ps1 writes the
// field in the same write that replaces the secret, as the digest of the
// secret it is replacing (its own, computed on this computer); the server's
// answer only says whether to keep it. The installer keeps it only with the
// same secret, so a re-enrolment (a new secret) is a new identity and every
// plan for the old one is refused here as wrong_target.
//
// One value, never "either": a plan names this computer only if it names
// the identity this computer holds now.

// EnrolmentIdentityProtocol is what this build reports in agent-status.json
// (`enrolmentIdentity`); heartbeat.ps1 reports it as agentEnrolmentIdentity.
const EnrolmentIdentityProtocol = 1

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IdentityFromState reads the enrolment identity from heartbeat.dat's bytes.
// A malformed enrolmentSecretSha256 is an error, never a fallback: this
// computer then names no identity and runs nothing.
func IdentityFromState(raw []byte) (string, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	var st struct {
		AgentSecret           string  `json:"agentSecret"`
		EnrolmentSecretSHA256 *string `json:"enrolmentSecretSha256"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.AgentSecret == "" {
		return "", errors.New("heartbeat.dat carries no device secret")
	}
	if st.EnrolmentSecretSHA256 == nil {
		return SecretSHA256(st.AgentSecret), nil
	}
	if !digestRE.MatchString(*st.EnrolmentSecretSHA256) {
		return "", errors.New("heartbeat.dat's enrolment identity is not a SHA-256 digest")
	}
	return *st.EnrolmentSecretSHA256, nil
}
