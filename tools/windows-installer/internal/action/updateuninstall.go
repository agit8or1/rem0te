package action

// Uninstalling an installed Windows update (0.252, §253):
// windows.update.uninstall@1, pm.update-rollback.
//
// The one parameter is the update's KB number ("KB5034122"), checked against
// UninstallKBRE and nothing else. The plan never names a package, a path or a
// command. The agent decides from Windows' own servicing stack:
//
//   - It lists the servicing packages with DISM (dism.exe /English /Online
//     /Get-Packages /Format:Table, parsed by ParseDismPackages) and reads the
//     manifest Windows keeps for each candidate (%SystemRoot%\servicing\
//     Packages\<identity>.mum, parsed by ParseServicingManifest), which names
//     the KB the package belongs to, its release type and whether it is
//     permanent.
//   - It refuses, before anything runs, when: no package names the KB
//     (not_found: not a Windows servicing update, such as a Defender
//     definition, an Office or driver update, or removed already); the KB's
//     package is not installed (not_installed: superseded, staged or pending
//     install); more than one installed package names it (ambiguous); its
//     manifest cannot be read (manifest_unreadable); it is not an update
//     (not_an_update: a feature, language or foundation package); it is a
//     servicing stack update or marked permanent (permanent). A package
//     already marked for removal is reported restart_required, never removed.
//   - It never uses wusa.exe. Microsoft's cumulative-update notes say a
//     combined servicing stack and cumulative update (2021 onwards) cannot be
//     removed with `wusa /uninstall`; the cumulative part is removed with
//     DISM /Remove-Package naming the cumulative update's own package, which
//     is what this does. The servicing stack part is permanent and refused.
//   - It removes the one package with dism.exe /English /Online
//     /Remove-Package /PackageName:<identity> /Quiet /NoRestart (an argument
//     array, no shell; DismRemoveArgs), and never restarts the computer.
//   - Afterwards it lists the packages again. Only when that list says the
//     package is no longer installed, and DISM did not ask for a restart, is
//     the result "succeeded". A restart DISM asks for, or a package left
//     "Uninstall Pending", is restart_required ("restart pending": it is
//     still in effect until then). A list that cannot be read afterwards is
//     uncertain (unverified), never succeeded. A package still installed is
//     failed.
//   - A plan the signer signed in direct mode is refused (direct_not_allowed):
//     uninstalling an update always needs its approvers.
//
// This package starts no process: UpdateServicing does, on Windows
// (update_uninstall_windows.go).

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// UpdateUninstallAction is the catalog id.
const UpdateUninstallAction = "windows.update.uninstall"

// UpdateServicing is Windows' servicing stack, read and, for one package,
// asked to remove it. Tests and the simulator fake it.
type UpdateServicing interface {
	// PackageTable is DISM's package list as it printed it
	// (dism.exe /English /Online /Get-Packages /Format:Table). It only reads.
	PackageTable() ([]byte, error)
	// Manifest reads at most max bytes of one package's manifest
	// (%SystemRoot%\servicing\Packages\<identity>.mum). It only reads.
	Manifest(identity string, max int) ([]byte, error)
	// RemovePackage runs DISM's removal of one package (DismRemoveArgs) and
	// waits at most timeout: the exit code, bounded output, and an error only
	// when it could not run or was killed at the timeout.
	RemovePackage(identity string, timeout time.Duration) (int, []byte, error)
}

var (
	// UninstallKBRE: the one parameter. "KB" and six to eight digits, never a leading zero.
	UninstallKBRE = regexp.MustCompile(`^KB[1-9][0-9]{5,7}$`)
	// PackageIdentityRE: a servicing package identity as DISM lists it
	// (name~publicKeyToken~arch~language~version). No separator, so it can
	// only ever name one file in the servicing folder.
	PackageIdentityRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.~-]{0,199}$`)
)

// UninstallableReleaseTypes are the release types an update package has.
// Anything else (Feature Pack, Language Pack, Foundation, OnDemand Pack) is
// a part of Windows, not an update, and is never removed from here.
var UninstallableReleaseTypes = []string{"Security Update", "Update", "Hotfix"}

// The package states DISM prints (/English).
const (
	StateInstalled        = "Installed"
	StateInstallPending   = "Install Pending"
	StateUninstallPending = "Uninstall Pending"
)

// Limits: the manifest read, the rows looked at, and DISM's removal.
const (
	MaxManifestBytes     = 256 << 10
	MaxServicingPackages = 5000
	updateRemoveTimeout  = 60 * time.Minute
	// DISM's exit codes: success, and success with a restart required (ERROR_SUCCESS_REBOOT_REQUIRED).
	dismRestartRequired = 3010
)

// DismListArgs and DismRemoveArgs are the only argument lists DISM is given.
// The identity was matched against PackageIdentityRE first; each value is
// one element, never joined into a command line.
func DismListArgs() []string {
	return []string{"/English", "/Online", "/Get-Packages", "/Format:Table"}
}
func DismRemoveArgs(identity string) []string {
	return []string{"/English", "/Online", "/Remove-Package", "/PackageName:" + identity, "/Quiet", "/NoRestart"}
}

// ServicingPackage is one row of DISM's table.
type ServicingPackage struct{ Identity, State, ReleaseType string }

// ParseDismPackages reads DISM's /Format:Table output: rows of
// "identity | state | release type | install time". The header, the rules
// and anything that is not such a row are skipped; an identity outside
// PackageIdentityRE is skipped too, so it can never name a file.
func ParseDismPackages(out []byte) []ServicingPackage {
	var rows []ServicingPackage
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "|")
		if len(f) < 3 {
			continue
		}
		id, st, rt := strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.TrimSpace(f[2])
		if id == "Package Identity" || !PackageIdentityRE.MatchString(id) || st == "" {
			continue
		}
		rows = append(rows, ServicingPackage{Identity: id, State: st, ReleaseType: rt})
		if len(rows) >= MaxServicingPackages {
			break
		}
	}
	return rows
}

// ServicingManifest is what a package's manifest says about it.
type ServicingManifest struct {
	// KB is the package element's identifier when it is a KB number ("" otherwise).
	KB          string
	ReleaseType string
	// Permanent: any element in it carries permanence="permanent", which the
	// servicing stack honours by refusing to uninstall the package.
	Permanent bool
}

// ParseServicingManifest reads a .mum: the first <package> element's
// identifier and releaseType, and a permanence attribute anywhere. A
// document with no package element is an error.
func ParseServicingManifest(raw []byte) (ServicingManifest, error) {
	var m ServicingManifest
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.Strict = false
	seen := false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		for _, a := range se.Attr {
			if strings.EqualFold(a.Name.Local, "permanence") && strings.EqualFold(strings.TrimSpace(a.Value), "permanent") {
				m.Permanent = true
			}
		}
		if strings.EqualFold(se.Name.Local, "package") && !seen {
			seen = true
			for _, a := range se.Attr {
				switch {
				case strings.EqualFold(a.Name.Local, "identifier") && UninstallKBRE.MatchString(strings.ToUpper(strings.TrimSpace(a.Value))):
					m.KB = strings.ToUpper(strings.TrimSpace(a.Value))
				case strings.EqualFold(a.Name.Local, "releaseType"):
					m.ReleaseType = strings.TrimSpace(a.Value)
				}
			}
		}
	}
	if !seen {
		return m, fmt.Errorf("no package element")
	}
	return m, nil
}

// UpdateUninstallParams parses exactly {kb}.
func UpdateUninstallParams(p map[string]any) (string, error) {
	if !exactKeys(p, "kb") {
		return "", paramErr("params must be exactly kb")
	}
	kb, ok := strField(p, "kb")
	if !ok || !UninstallKBRE.MatchString(kb) {
		return "", paramErr("kb must be KB and six to eight digits")
	}
	return kb, nil
}

func updateUninstallParamsOK(p map[string]any) bool {
	_, err := UpdateUninstallParams(p)
	return err == nil
}

func releaseTypeOK(rt string) bool {
	for _, x := range UninstallableReleaseTypes {
		if strings.EqualFold(rt, x) {
			return true
		}
	}
	return false
}

// kbPackage is one package found for the KB, with its manifest.
type kbPackage struct {
	ServicingPackage
	Manifest    ServicingManifest
	ManifestErr error
}

// findKB lists the packages and reads the manifest of every update-like
// row, keeping those whose manifest names kb. An error means the list
// itself could not be had.
func findKB(o Options, kb string) ([]kbPackage, error) {
	raw, err := o.Servicing.PackageTable()
	if err != nil {
		return nil, err
	}
	rows := ParseDismPackages(raw)
	if len(rows) == 0 {
		return nil, fmt.Errorf("DISM listed no servicing packages")
	}
	var out []kbPackage
	for _, r := range rows {
		// A package whose name carries the KB is read whatever its release
		// type, so a refusal can say what it is; the rest only when they are
		// updates (a cumulative update's name never carries its KB).
		if !releaseTypeOK(r.ReleaseType) && !strings.Contains(strings.ToUpper(r.Identity), kb) {
			continue
		}
		b, err := o.Servicing.Manifest(r.Identity, MaxManifestBytes)
		if err != nil {
			if strings.Contains(strings.ToUpper(r.Identity), kb) {
				out = append(out, kbPackage{ServicingPackage: r, ManifestErr: err})
			}
			continue
		}
		m, err := ParseServicingManifest(b)
		if err != nil {
			if strings.Contains(strings.ToUpper(r.Identity), kb) {
				out = append(out, kbPackage{ServicingPackage: r, ManifestErr: err})
			}
			continue
		}
		if m.KB == kb || (m.KB == "" && strings.Contains(strings.ToUpper(r.Identity), kb)) {
			out = append(out, kbPackage{ServicingPackage: r, Manifest: m})
		}
	}
	return out, nil
}

func stateIs(s, want string) bool { return strings.EqualFold(strings.TrimSpace(s), want) }

func statesOf(ps []kbPackage) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.State)
	}
	return clip80(strings.Join(s, ","))
}

// decideUninstall reads the computer and returns the one package to remove,
// or the final Result that ends the job here. obs gains what was seen.
func decideUninstall(o Options, kb string, obs map[string]string) (*kbPackage, *Result) {
	ps, err := findKB(o, kb)
	if err != nil {
		return nil, &Result{Outcome: "not_executed", Reason: "servicing_unreadable", Observed: obs,
			Detail: "Windows' list of installed packages could not be read (DISM): " + trim(err.Error()) + "; nothing was run"}
	}
	obs["packagesFound"] = fmt.Sprint(len(ps))
	if len(ps) == 0 {
		return nil, &Result{Outcome: "refused", Reason: "not_found", Observed: obs,
			Detail: kb + " is not an installed Windows servicing package on this computer: it may have been removed already, or it is not a Windows update (a Defender definition, an Office, driver or Store update), which this action cannot remove; nothing was run"}
	}
	obs["states"] = statesOf(ps)
	for _, p := range ps {
		if stateIs(p.State, StateUninstallPending) {
			obs["package"] = clip80(p.Identity)
			return nil, &Result{Outcome: "restart_required", Reason: "uninstall_pending", Observed: obs, ExecutedAt: o.now().UTC().Format(time.RFC3339),
				Detail: "restart pending: Windows already has " + kb + " marked for removal at the next restart; it stays in effect until then. Nothing was run and the computer was not restarted"}
		}
	}
	var installed []kbPackage
	for _, p := range ps {
		if stateIs(p.State, StateInstalled) {
			installed = append(installed, p)
		}
	}
	switch {
	case len(installed) == 0:
		why := "it is listed but not installed (" + obs["states"] + "): superseded by a later update, staged, or waiting for a restart to finish installing"
		return nil, &Result{Outcome: "refused", Reason: "not_installed", Observed: obs, Detail: kb + " cannot be uninstalled here: " + why + "; nothing was run"}
	case len(installed) > 1:
		return nil, &Result{Outcome: "refused", Reason: "ambiguous", Observed: obs,
			Detail: fmt.Sprintf("%d installed packages name %s; removing one of them would leave the update part-installed, so nothing was run. Remove it at the computer (Settings, Windows Update, Update history, Uninstall updates)", len(installed), kb)}
	}
	p := installed[0]
	obs["package"] = clip80(p.Identity)
	obs["releaseType"] = clip80(p.ReleaseType)
	if p.ManifestErr != nil {
		return nil, &Result{Outcome: "refused", Reason: "manifest_unreadable", Observed: obs,
			Detail: "the package's servicing manifest could not be read, so whether Windows allows it to be removed is unknown; nothing was run"}
	}
	if !releaseTypeOK(p.ReleaseType) || (p.Manifest.ReleaseType != "" && !releaseTypeOK(p.Manifest.ReleaseType)) {
		return nil, &Result{Outcome: "refused", Reason: "not_an_update", Observed: obs,
			Detail: "the package is a " + clip80(p.ReleaseType) + ", part of Windows rather than an update; it is not removed from here"}
	}
	if p.Manifest.Permanent || strings.Contains(strings.ToLower(p.Identity), "servicingstack") {
		obs["permanent"] = "true"
		return nil, &Result{Outcome: "refused", Reason: "permanent", Observed: obs,
			Detail: kb + " is permanent: Windows does not allow it to be uninstalled (servicing stack updates, and packages Microsoft marks permanent, cannot be removed by anyone); nothing was run"}
	}
	obs["permanent"] = "false"
	return &p, nil
}

// updateUninstallPrecheck runs after verify and the signed pause, before the
// executing journal entry. It only reads.
func updateUninstallPrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "uninstalling an update always needs its approvers; it is never signed in direct mode")
	}
	if o.Servicing == nil {
		return &Result{Outcome: "failed", Reason: "no_servicing", Detail: "this agent cannot uninstall updates here"}
	}
	kb, err := UpdateUninstallParams(p.Params)
	if err != nil {
		return &Result{Outcome: "refused", Reason: "params_not_allowed", Detail: err.Error()}
	}
	obs := map[string]string{"kb": kb}
	if _, final := decideUninstall(o, kb, obs); final != nil {
		return final
	}
	return nil
}

// packageStateNow is the identity's state in a fresh list: its state,
// "absent" when DISM no longer lists it, or "unknown" when the list could
// not be read.
func packageStateNow(o Options, identity string) string {
	raw, err := o.Servicing.PackageTable()
	if err != nil {
		return "unknown"
	}
	rows := ParseDismPackages(raw)
	if len(rows) == 0 {
		return "unknown"
	}
	for _, r := range rows {
		if strings.EqualFold(r.Identity, identity) {
			return r.State
		}
	}
	return "absent"
}

// stillInstalled: a state in which the update is still in effect.
func stillInstalled(s string) bool {
	return stateIs(s, StateInstalled) || stateIs(s, StateInstallPending) || stateIs(s, "Partially Installed")
}

func uninstallUpdate(p *Plan, o Options) Result {
	r := started(o)
	kb, err := UpdateUninstallParams(p.Params) // verified already; checked again before use
	if err != nil || o.Servicing == nil {
		r.Outcome, r.Reason, r.Detail = "refused", "params_not_allowed", "the parameters are outside this agent's catalog"
		return r
	}
	r.Observed["kb"] = kb
	// Decided again, from what the computer says now.
	pkg, final := decideUninstall(o, kb, r.Observed)
	if final != nil {
		final.ExecutedAt, final.AgentSHA256 = r.ExecutedAt, r.AgentSHA256
		return *final
	}
	if !PackageIdentityRE.MatchString(pkg.Identity) {
		r.Outcome, r.Reason, r.Detail = "refused", "params_not_allowed", "the package identity is outside the closed charset"
		return r
	}
	r.Observed["stateBefore"] = clip80(pkg.State)
	journalStep(o, p, "removing")
	code, out, err := o.Servicing.RemovePackage(pkg.Identity, swTimeout(o, updateRemoveTimeout))
	if isTimeout(err) {
		r.Outcome, r.Reason, r.Detail = "uncertain", "timeout", "DISM did not finish in time and was stopped; the update may be part-removed. Check the computer and reconcile"
		r.Observed["stateAfter"] = clip80(packageStateNow(o, pkg.Identity))
		return r
	}
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "uninstall_failed", "DISM could not be run: "+trim(err.Error())
		return r
	}
	r.Observed["exitCode"] = fmt.Sprint(code)
	if code != 0 && code != dismRestartRequired {
		r.Observed["exitHex"] = exitHex(code)
	}
	journalStep(o, p, "verifying")
	after := packageStateNow(o, pkg.Identity)
	r.Observed["stateAfter"] = clip80(after)
	restart := code == dismRestartRequired || stateIs(after, StateUninstallPending)
	r.Observed["restartRequired"] = fmt.Sprint(restart)
	switch {
	case after == "unknown":
		r.Outcome, r.Reason, r.Detail = "uncertain", "unverified", fmt.Sprintf("DISM exited %d, but the list of installed packages could not be read afterwards, so whether %s is still installed is unknown. Check the computer and reconcile", code, kb)
	case stillInstalled(after) && code != 0 && code != dismRestartRequired:
		r.Outcome, r.Reason, r.Detail = "failed", "uninstall_failed", fmt.Sprintf("DISM exited %d (%s) and %s is still installed: %s", code, exitHex(code), kb, trim(strings.TrimSpace(string(out))))
	case stillInstalled(after) && !restart:
		r.Outcome, r.Reason, r.Detail = "failed", "not_effective", "DISM reported success but "+kb+" is still installed"
	case restart:
		r.Outcome, r.Reason, r.Detail = "restart_required", "restart_pending", "restart pending: Windows removes "+kb+" at the next restart and it stays in effect until then; the computer was not restarted"
	default:
		r.Observed["effective"] = "true"
		r.Outcome, r.Detail = "succeeded", "uninstalled: Windows no longer lists "+kb+"'s package as installed"
	}
	return r
}

// updateUninstallInterrupted says what the computer lists for the KB now. It reads only.
func updateUninstallInterrupted(params map[string]any, o Options) map[string]string {
	kb, err := UpdateUninstallParams(params)
	if err != nil || o.Servicing == nil {
		return nil
	}
	ps, err := findKB(o, kb)
	if err != nil {
		return map[string]string{"kb": kb, "statesNow": "unknown"}
	}
	return map[string]string{"kb": kb, "statesNow": statesOf(ps)}
}

// DecideUpdateUninstall is the read-only decision for kb on this computer:
// the package identity that would be removed, or the Result that would end
// the job before anything runs. It never removes anything (the Windows lab's
// dry run, TestLabUpdateServicingDryRun, uses it).
func DecideUpdateUninstall(o Options, kb string) (string, *Result) {
	if o.Servicing == nil || !UninstallKBRE.MatchString(kb) {
		return "", refuse("params_not_allowed", "no servicing stack, or not a KB number")
	}
	pkg, final := decideUninstall(o, kb, map[string]string{"kb": kb})
	if final != nil {
		return "", final
	}
	return pkg.Identity, nil
}
