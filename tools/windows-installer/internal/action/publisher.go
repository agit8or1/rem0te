package action

// Publisher verification for curated applications (0.255, §257).
//
// The curated application catalog (apps/api/src/software/curated-apps.json)
// names, for each application, the Authenticode signer its installer must
// carry. This agent holds that list compiled in (curated_publishers.go,
// generated from the catalog by scripts/gen-curated-publishers.mjs and
// compared with it by TestCuratedPublishersMatchCatalog), so the expected
// publisher reaches the computer inside the signed agent release, never in a
// plan's parameters: windows.software.install@1's parameters stay exactly
// what they were.
//
// For a package the list names, installSoftware checks the downloaded
// installer after its SHA-256 and manifest checks and before winget is asked
// to install anything: the signature must be valid (WinVerifyTrust: the file
// is unmodified, the chain is trusted and not revoked) and the signer's name
// must be one the catalog lists, exactly. Anything else is refused and
// nothing is run. A package the list does not name is installed as before,
// hash-pinned only.
//
// The bytes checked are the bytes installed: winget's own install downloads
// the installer again from the verified local manifest and refuses it unless
// its SHA-256 is the pinned one, which is the SHA-256 of the file checked
// here.
//
// The decision (PublisherDecision) is pure and tested on Linux. The check
// itself (SignatureVerifier) is Windows-only (software_signature_windows.go,
// WinVerifyTrust and the signer certificate's simple display name) and has
// not been run on a real Windows computer.

import "strings"

// Signature is what a SignatureVerifier found on one file.
type Signature struct {
	// Status: valid | not_signed | invalid (the file does not match its
	// signature) | untrusted (chain, root, expiry, revocation or purpose).
	Status string `json:"status"`
	// Signer: the signing certificate's simple display name (its subject
	// CN, as Windows shows "Verified publisher"); empty when not signed.
	Signer string `json:"signer,omitempty"`
}

// SignatureVerifier checks one file's Authenticode signature. An error means
// the check itself could not be made; the caller refuses.
type SignatureVerifier interface {
	Verify(path string) (Signature, error)
}

// ExpectedPublishers: the signer names the curated catalog lists for a
// winget package (case-insensitive id, as winget's ids are), and whether the
// catalog names the package at all.
func ExpectedPublishers(packageID string) ([]string, bool) {
	p, ok := curatedPublishers[strings.ToLower(packageID)]
	return p, ok
}

// PublisherDecision decides whether an installer may run, from what the
// verifier found (or the error it returned) and the signer names expected.
// ok is true only for a valid signature whose signer is one of expected,
// compared exactly; every other answer is a refusal with its reason.
func PublisherDecision(sig Signature, err error, expected []string) (ok bool, reason, detail string) {
	if err != nil {
		return false, "signature_unverifiable", "the installer's Authenticode signature could not be checked (" + trim(err.Error()) + "); nothing was installed"
	}
	if len(expected) == 0 {
		return false, "signature_unverifiable", "the curated catalog names no publisher for this package; nothing was installed"
	}
	switch sig.Status {
	case "valid":
	case "not_signed":
		return false, "publisher_unsigned", "the installer is not Authenticode signed, and the curated catalog expects " + quoteList(expected) + "; nothing was installed"
	case "invalid":
		return false, "signature_invalid", "the installer does not match its Authenticode signature; nothing was installed"
	case "untrusted":
		return false, "signature_invalid", "the installer's Authenticode signature does not chain to a trusted, unrevoked certificate; nothing was installed"
	default:
		return false, "signature_unverifiable", "the installer's Authenticode signature was not reported as valid; nothing was installed"
	}
	if sig.Signer == "" {
		return false, "signature_unverifiable", "the installer's signer has no name to compare; nothing was installed"
	}
	for _, e := range expected {
		if e != "" && sig.Signer == e {
			return true, "", ""
		}
	}
	return false, "publisher_mismatch", "the installer is signed by \"" + clip80(sig.Signer) + "\", not " + quoteList(expected) + " as the curated catalog expects; nothing was installed"
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = "\"" + x + "\""
	}
	return strings.Join(q, " or ")
}

// checkPublisher runs the check for a package the curated catalog names, and
// records what it saw. It returns false, with r set to the refusal, when the
// installer may not run; true when the package is not curated or its
// publisher is the expected one.
func checkPublisher(o Options, p *Plan, s *SoftwareSpec, inst string, r *Result) bool {
	expected, curated := ExpectedPublishers(s.PackageID)
	if !curated {
		return true
	}
	journalStep(o, p, "verifying_publisher")
	r.Observed["publisherExpected"] = clip80(strings.Join(expected, " | "))
	if o.Signatures == nil {
		r.Outcome, r.Reason, r.Detail = "refused", "signature_unverifiable", "this agent cannot check Authenticode signatures, and the curated catalog requires it for this package; nothing was installed"
		return false
	}
	sig, err := o.Signatures.Verify(inst)
	if err == nil {
		r.Observed["signature"] = clip80(sig.Status)
		if sig.Signer != "" {
			r.Observed["signer"] = clip80(sig.Signer)
		}
	}
	ok, reason, detail := PublisherDecision(sig, err, expected)
	if !ok {
		r.Outcome, r.Reason, r.Detail = "refused", reason, detail
		return false
	}
	r.Observed["publisherVerified"] = "true"
	return true
}
