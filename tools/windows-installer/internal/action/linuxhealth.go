package action

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// linux.health.check@1 (0.256, §258, linux.health-check): the Linux
// management worker's first and, in 0.256, only action. It reads; it never
// writes, installs, refreshes, locks, unlocks, deletes or signals anything.
//
// Every fact is optional. A fact the worker could not read is null (or
// "unknown"), never "fine": a lock file that cannot be checked is "unknown",
// not "free"; a package database whose check did not run is null, not ok.
// The executor here only assembles and bounds what the probe read; the
// probe (internal/linuxhost, the worker's own) does the reading, through
// fixed paths and, for two read-only checks, a fixed argument list run
// without a shell.

// LinuxProbe is what linux.health.check reads. internal/linuxhost
// implements it for a real Linux machine; tests fake it.
type LinuxProbe interface {
	Health() LinuxHealth
}

// FSFree is one filesystem's free space as statfs reports it to root.
type FSFree struct {
	Path        string  `json:"path"`
	FreeBytes   *uint64 `json:"freeBytes"`
	InodesFree  *uint64 `json:"inodesFree"`
	InodesTotal *uint64 `json:"inodesTotal"`
}

// AutoUpdater is one automatic updater that could compete with a patch.
// Enabled and Active are null when they could not be read.
type AutoUpdater struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`
	Active  *bool  `json:"active"`
}

// LinuxHealth is the result's linuxHealth field. Field names and bounds are
// the portal's (actions.service.ts LinuxHealthResult): change both together.
type LinuxHealth struct {
	BootID    string  `json:"bootId"`
	Kernel    string  `json:"kernel"`
	UptimeSec *int64  `json:"uptimeSec"`
	Root      *FSFree `json:"root"`
	Var       *FSFree `json:"var"`
	// PM: which package manager family this computer has: "dpkg", "rpm",
	// "apk" or "none".
	PM string `json:"pm"`
	// PMLock: "free", "held" or "unknown"; PMLocksHeld names the held ones.
	PMLock      string   `json:"pmLock"`
	PMLocksHeld []string `json:"pmLocksHeld"`
	// PMDBOK: the package database's own read-only check (dpkg --audit,
	// rpmdb --verifydb); null when it did not run or could not decide.
	PMDBOK     *bool         `json:"pmDbOk"`
	PMDBDetail string        `json:"pmDbDetail"`
	Updaters   []AutoUpdater `json:"autoUpdaters"`
	Errors     []string      `json:"errors"`
	CheckedAt  string        `json:"checkedAt"`
}

// Bounds, the same as the portal's.
const (
	maxHealthText     = 200
	maxHealthUpdaters = 16
	maxHealthLocks    = 16
	maxHealthErrors   = 16
)

var (
	bootIDRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	healthWord = regexp.MustCompile(`^[A-Za-z0-9._@:+-]{1,64}$`)
	pmFamilies = map[string]bool{"dpkg": true, "rpm": true, "apk": true, "none": true}
	pmLocks    = map[string]bool{"free": true, "held": true, "unknown": true}
)

// inert keeps printable ASCII, clamped.
func inert(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= n {
			break
		}
	}
	return b.String()
}

// Bounded returns h as the result may carry it: every string inert and
// clamped, every list capped, every closed word one of its values (else
// unknown), a boot id that is not one dropped.
func (h LinuxHealth) Bounded() LinuxHealth {
	out := LinuxHealth{UptimeSec: h.UptimeSec, Root: h.Root, Var: h.Var, PMDBOK: h.PMDBOK, CheckedAt: h.CheckedAt,
		PMLocksHeld: []string{}, Updaters: []AutoUpdater{}, Errors: []string{}}
	if bootIDRE.MatchString(h.BootID) {
		out.BootID = h.BootID
	}
	out.Kernel = inert(h.Kernel, 64)
	out.PM = h.PM
	if !pmFamilies[out.PM] {
		out.PM = "none"
	}
	out.PMLock = h.PMLock
	if !pmLocks[out.PMLock] {
		out.PMLock = "unknown"
	}
	for _, l := range h.PMLocksHeld {
		if len(out.PMLocksHeld) < maxHealthLocks && strings.HasPrefix(l, "/") {
			out.PMLocksHeld = append(out.PMLocksHeld, inert(l, 120))
		}
	}
	if len(out.PMLocksHeld) > 0 {
		out.PMLock = "held"
	}
	out.PMDBDetail = inert(h.PMDBDetail, maxHealthText)
	for _, u := range h.Updaters {
		if len(out.Updaters) < maxHealthUpdaters && healthWord.MatchString(u.Name) {
			out.Updaters = append(out.Updaters, u)
		}
	}
	for _, e := range h.Errors {
		if len(out.Errors) < maxHealthErrors {
			out.Errors = append(out.Errors, inert(e, maxHealthText))
		}
	}
	for _, f := range []*FSFree{out.Root, out.Var} {
		if f != nil {
			f.Path = inert(f.Path, 64)
		}
	}
	return out
}

func linuxHealthCheck(_ *Plan, o Options) Result {
	r := Result{ExecutedAt: o.now().UTC().Format(time.RFC3339), Observed: map[string]string{}}
	if s, err := o.Platform.SelfSHA256(); err == nil {
		r.AgentSHA256 = s
	}
	if o.Linux == nil {
		r.Outcome, r.Reason, r.Detail = "failed", "no_probe", "this agent cannot read Linux health"
		return r
	}
	h := o.Linux.Health().Bounded()
	if h.CheckedAt == "" {
		h.CheckedAt = r.ExecutedAt
	}
	r.LinuxHealth = &h
	r.Observed["pmLock"] = h.PMLock
	switch {
	case h.PMDBOK == nil:
		r.Observed["pmDb"] = "unknown"
	case *h.PMDBOK:
		r.Observed["pmDb"] = "ok"
	default:
		r.Observed["pmDb"] = "problems"
	}
	if h.Kernel != "" {
		r.Observed["kernel"] = inert(h.Kernel, 80)
	}
	if h.BootID == "" && h.Kernel == "" && h.UptimeSec == nil && h.Root == nil {
		// Nothing at all could be read: that is a failure to look, never a
		// clean bill of health.
		r.Outcome, r.Reason, r.Detail = "failed", "unreadable", "none of the health facts could be read on this computer"
		return r
	}
	active := 0
	for _, u := range h.Updaters {
		if u.Active != nil && *u.Active {
			active++
		}
	}
	r.Outcome = "succeeded"
	r.Detail = inert(fmt.Sprintf("read: package manager %s, lock %s, database %s, %d automatic updater(s) active, %d fact(s) unreadable",
		h.PM, h.PMLock, r.Observed["pmDb"], active, len(h.Errors)), 500)
	return r
}
