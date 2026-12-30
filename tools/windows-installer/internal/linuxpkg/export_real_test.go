//go:build linuxpkg_real && linux

package linuxpkg

// For the worker's real-distro test (real_worker_test.go, package
// linuxpkg_test), which drives the install path through internal/action and
// internal/linuxworker and so cannot live in this package (they import it).
var (
	InThrowawayContainer = inThrowawayContainer
	PrepareDowngrade     = prepareDowngrade
	InstalledVersionOf   = installedVersion
)

// WriteGateTo writes a gate result for scripts/check-result.mjs.
func WriteGateTo(path, state, detail string) error {
	return writeGateFile(path, gateResult{State: state, Detail: detail})
}
