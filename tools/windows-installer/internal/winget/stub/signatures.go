package stub

// The simulated Authenticode check (0.255, §257): what WinVerifyTrust and
// the signer certificate would say about a downloaded installer. The file is
// identified by its SHA-256 among the packages the state offers, so the
// answer is about the bytes the agent actually downloaded. The agent's
// decision (internal/action/publisher.go) is what the tests and the
// simulator exercise; the Windows check (software_signature_windows.go) is
// not run by any of this.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// Signature is one installer's simulated Authenticode result. Status is
// valid, not_signed, invalid or untrusted; Error, when set, makes the check
// itself fail with that text.
type Signature struct {
	Status string `json:"status"`
	Signer string `json:"signer,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Signatures answers for files whose content is a package's installer.
type Signatures struct{ State string }

// Verify: the Signature of the package whose installer has this file's
// SHA-256; an installer with none is not signed; a file that is no
// package's installer is an error.
func (v Signatures) Verify(path string) (Signature, error) {
	s, err := Load(v.State)
	if err != nil {
		return Signature{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return Signature{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Signature{}, err
	}
	got := hex.EncodeToString(h.Sum(nil))
	for _, p := range s.Packages {
		sum := sha256.Sum256([]byte(p.Installer))
		if hex.EncodeToString(sum[:]) != got {
			continue
		}
		if p.Signature == nil {
			return Signature{Status: "not_signed"}, nil
		}
		if p.Signature.Error != "" {
			return Signature{}, errors.New(p.Signature.Error)
		}
		return *p.Signature, nil
	}
	return Signature{}, errors.New("stub: the file is no offered package's installer")
}
