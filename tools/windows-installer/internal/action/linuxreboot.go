package action

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// linux.services.restart@1 and linux.reboot@1 (0.261, §263,
// pm.linux-services-restart, pm.linux-reboot): the Linux management
// worker's first two actions that change anything, apart from packages.
//
// linux.services.restart@1 restarts named systemd services with
// `systemctl try-restart <unit>`, which restarts a running unit and never
// starts a stopped one. The portal names only units the computer's latest
// signed scan listed as needing a restart; the worker asks its own
// detection again and restarts only those still listed, and checks each is
// active afterwards. On a computer without systemd it refuses: it never
// guesses another init system.
//
// linux.reboot@1 schedules a warned reboot, `shutdown -r +N <message>`,
// where the message is linuxpkg.RebootMessage (a compiled-in sentence and
// the minutes). Its basis is "required" (the computer's own detection must
// say a reboot is required NOW: unknown is never required) or "authorized"
// (a person authorized a reboot whatever the detection says, and the plan's
// approvers signed that). It is refused outright on a container (restart it
// from its host) and on a Proxmox VE node (the rolling-maintenance flow of
// batch 12), defers while anyone is logged in unless the signed plan says
// otherwise, and refuses while a shutdown is already pending or while an
// earlier reboot of this worker has not been checked. What it observed
// before is kept in a record, and after the reboot the worker checks the
// computer against it (RebootCheck) and reports that, signed.

// LinuxOps is what these two actions do on the worker's machine.
// internal/linuxhost implements it through internal/linuxpkg; tests fake it.
type LinuxOps interface {
	RebootFacts() linuxpkg.RebootFacts
	// RestartCandidates: nil when it cannot be known.
	RestartCandidates() []string
	UnitState(unit string) string
	TryRestart(unit string) error
	// Sessions: people logged in. An error means "someone may be".
	Sessions() (n int, source string, err error)
	ScheduleReboot(minutes int) error
	// PostBoot: a fresh, read-only scan's boot, kernel and database check.
	PostBoot() linuxpkg.PostBoot
	Sleep(time.Duration)
}

// Bounds shared with the portal (linux-reboot.ts).
const (
	MaxRestartUnits     = 16
	MaxRequiredUnits    = 16
	RebootBasisRequired = "required"
	RebootBasisAuthed   = "authorized"
)

var kernelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)

func stringList(v any, max int, ok func(string) bool) ([]string, bool) {
	arr, isArr := v.([]any)
	if !isArr || len(arr) > max {
		return nil, false
	}
	seen := map[string]bool{}
	out := []string{}
	for _, x := range arr {
		s, isStr := x.(string)
		if !isStr || !ok(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}

// RestartUnits returns the plan's units, or nil unless the params are
// exactly {"units": [1..16 distinct restartable service units]}.
func RestartUnits(p map[string]any) []string {
	if len(p) != 1 {
		return nil
	}
	u, ok := stringList(p["units"], MaxRestartUnits, linuxpkg.RestartableUnit)
	if !ok || len(u) == 0 {
		return nil
	}
	return u
}

// servicesRestartParamsOK: linux.services.restart@1's closed parameters (§263).
func servicesRestartParamsOK(p map[string]any) bool { return RestartUnits(p) != nil }

// linuxRebootParamsOK: linux.reboot@1's closed parameters (§263).
func linuxRebootParamsOK(p map[string]any) bool { _, ok := ParseRebootParams(p); return ok }

// RebootParams is linux.reboot@1's closed parameter set.
type RebootParams struct {
	Basis          string
	GraceMinutes   int
	IgnoreSessions bool
	ExpectedKernel string
	RequiredUnits  []string
}

// ParseRebootParams accepts exactly {basis, graceMinutes, ignoreSessions,
// expectedKernel, requiredUnits}, every one present and in range.
func ParseRebootParams(p map[string]any) (RebootParams, bool) {
	var r RebootParams
	if len(p) != 5 {
		return r, false
	}
	b, _ := p["basis"].(string)
	if b != RebootBasisRequired && b != RebootBasisAuthed {
		return r, false
	}
	r.Basis = b
	g, ok := p["graceMinutes"].(float64)
	if !ok || g != float64(int(g)) || int(g) < linuxpkg.MinRebootMinutes || int(g) > linuxpkg.MaxRebootMinutes {
		return r, false
	}
	r.GraceMinutes = int(g)
	ig, ok := p["ignoreSessions"].(bool)
	if !ok {
		return r, false
	}
	r.IgnoreSessions = ig
	switch k := p["expectedKernel"].(type) {
	case nil:
		if _, present := p["expectedKernel"]; !present {
			return r, false
		}
	case string:
		if !kernelRE.MatchString(k) {
			return r, false
		}
		r.ExpectedKernel = k
	default:
		return r, false
	}
	units, ok := stringList(p["requiredUnits"], MaxRequiredUnits, func(s string) bool { return linuxpkg.ServiceUnitRE.MatchString(s) })
	if !ok {
		return r, false
	}
	r.RequiredUnits = units
	return r, true
}

func needLinuxOps(o Options) *Result {
	if o.LinuxOps == nil {
		return &Result{Outcome: "failed", Reason: "no_linux_ops", Detail: "this worker cannot restart services or reboot this computer"}
	}
	return nil
}

// ── linux.services.restart@1 ────────────────────────────────────────────────

func servicesRestartPrecheck(p *Plan, o Options) *Result {
	if r := needLinuxOps(o); r != nil {
		return r
	}
	if RestartUnits(p.Params) == nil {
		return &Result{Outcome: "refused", Reason: "params_not_allowed", Detail: "the units are not restartable service names"}
	}
	f := o.LinuxOps.RebootFacts()
	if f.Init != "systemd" {
		return &Result{Outcome: "refused", Reason: "not_supported", Observed: map[string]string{"init": f.Init},
			Detail: "this computer does not run systemd (init: " + f.Init + "); Rem0te restarts services only through systemctl try-restart and does not guess another init system"}
	}
	return nil
}

func servicesRestart(p *Plan, o Options) Result {
	r := started(o)
	units := RestartUnits(p.Params)
	cands := o.LinuxOps.RestartCandidates()
	if cands == nil {
		r.Outcome, r.Reason, r.Detail = "not_executed", "restart_state_unknown", "this computer cannot tell which services need a restart now, so none was restarted"
		return r
	}
	listed := map[string]bool{}
	for _, c := range cands {
		listed[c] = true
	}
	restarted, failed, skipped := 0, 0, 0
	for _, u := range units {
		key := "unit:" + u
		if !listed[u] {
			// Not (or no longer) listed by this computer's own detection: never restarted.
			r.Observed[key] = "not_listed"
			skipped++
			continue
		}
		before := o.LinuxOps.UnitState(u)
		if before != "active" {
			// try-restart would leave it as it is; it is not started.
			r.Observed[key] = "not_running:" + before
			skipped++
			continue
		}
		journalStep(o, p, "restarting "+u)
		if err := o.LinuxOps.TryRestart(u); err != nil {
			r.Observed[key] = "restart_failed"
			r.Detail = trim(err.Error())
			failed++
			continue
		}
		state := "unknown"
		ok := true
		checks := o.Checks
		if checks == nil {
			checks = []time.Duration{5 * time.Second, 15 * time.Second}
		}
		for _, d := range checks {
			o.LinuxOps.Sleep(d)
			state = o.LinuxOps.UnitState(u)
			if state != "active" {
				ok = false
			}
		}
		if ok {
			r.Observed[key] = "restarted:active"
			restarted++
		} else {
			r.Observed[key] = "restarted:" + state
			failed++
		}
	}
	r.Observed["restarted"] = strconv.Itoa(restarted)
	r.Observed["failed"] = strconv.Itoa(failed)
	r.Observed["skipped"] = strconv.Itoa(skipped)
	switch {
	case failed > 0:
		r.Outcome, r.Reason = "failed", "did_not_remain_active"
		if r.Detail == "" {
			r.Detail = strconv.Itoa(failed) + " service(s) were not active at every check after the restart"
		}
	case restarted == 0:
		r.Outcome, r.Detail = "no_change", "no named service was both listed as needing a restart and running, so nothing was restarted"
	default:
		r.Outcome, r.Detail = "succeeded", strconv.Itoa(restarted)+" service(s) restarted and active at every check"
	}
	return r
}

func servicesRestartInterrupted(params map[string]any, o Options) map[string]string {
	if o.LinuxOps == nil {
		return nil
	}
	out := map[string]string{}
	for _, u := range RestartUnits(params) {
		out["unit:"+u] = o.LinuxOps.UnitState(u)
	}
	return out
}

// ── linux.reboot@1 ──────────────────────────────────────────────────────────

// LinuxRebootRecord is what the worker keeps between scheduling a reboot and
// checking the computer after it. One at a time: a second reboot is refused
// while one is recorded and not yet checked.
type LinuxRebootRecord struct {
	JobID          string   `json:"jobId"`
	BootIDBefore   string   `json:"bootIdBefore"`
	KernelBefore   string   `json:"kernelBefore"`
	ExpectedKernel string   `json:"expectedKernel"`
	RequiredUnits  []string `json:"requiredUnits"`
	ScheduledFor   string   `json:"scheduledFor"`
	RecordedAt     string   `json:"recordedAt"`
	// Checks: how many times the post-boot check found units still starting.
	Checks int `json:"checks"`
}

// LinuxRebootRecordPath is where the record lives in the worker's state.
func LinuxRebootRecordPath(stateDir string) string {
	return filepath.Join(stateDir, "actions", "linux-reboot.json")
}

// ReadRebootRecord reads the record; ok is false when there is none (or it is unreadable).
func ReadRebootRecord(stateDir string) (LinuxRebootRecord, bool) {
	var rec LinuxRebootRecord
	b, err := os.ReadFile(LinuxRebootRecordPath(stateDir))
	if err != nil || json.Unmarshal(b, &rec) != nil || !jobRE.MatchString(rec.JobID) {
		return rec, false
	}
	return rec, true
}

// WriteRebootRecord replaces the record.
func WriteRebootRecord(stateDir string, rec LinuxRebootRecord) error {
	return atomicWrite(LinuxRebootRecordPath(stateDir), rec)
}

// ClearRebootRecord removes it, once the portal has the check.
func ClearRebootRecord(stateDir string) error {
	err := os.Remove(LinuxRebootRecordPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func rebootPrecheckLinux(p *Plan, o Options) *Result {
	if r := needLinuxOps(o); r != nil {
		return r
	}
	rp, ok := ParseRebootParams(p.Params)
	if !ok {
		return &Result{Outcome: "refused", Reason: "params_not_allowed", Detail: "the reboot parameters are not allowed"}
	}
	f := o.LinuxOps.RebootFacts()
	obs := map[string]string{"init": f.Init, "virt": f.VirtKind}
	// Never through this action: a container (its host restarts it) and a
	// Proxmox VE node (the rolling-maintenance flow). Unknown is not "a VM".
	if f.VirtKind == "lxc" || (f.Container != nil && *f.Container) {
		return &Result{Outcome: "refused", Reason: "lxc_container", Observed: obs,
			Detail: "this computer is a container: restart the container from its host. Container restarts through the Proxmox host arrive with batch 12; linux.reboot@1 never reboots a container"}
	}
	if f.Container == nil {
		return &Result{Outcome: "refused", Reason: "container_unknown", Observed: obs,
			Detail: "this computer cannot tell whether it is a container, so it was not rebooted"}
	}
	if f.ProxmoxNode {
		return &Result{Outcome: "refused", Reason: "proxmox_node", Observed: obs,
			Detail: "this computer is a Proxmox VE node: Rem0te never reboots a node through linux.reboot@1. Node reboots belong to the rolling-maintenance flow (one node per cluster, quorum, HA and migrations checked), which arrives with batch 12"}
	}
	if f.Init != "systemd" {
		return &Result{Outcome: "refused", Reason: "not_supported", Observed: obs,
			Detail: "this computer does not run systemd (init: " + f.Init + "); Rem0te schedules a reboot only where it can see a pending shutdown, and does not guess another init system"}
	}
	if rp.Basis == RebootBasisRequired {
		switch {
		case f.Required == nil:
			obs["rebootRequired"] = "unknown"
			return &Result{Outcome: "not_executed", Reason: "reboot_state_unknown", Observed: obs,
				Detail: "this computer cannot tell whether a reboot is required (" + trim(f.Reason) + "), and an unknown requirement never reboots it"}
		case !*f.Required:
			obs["rebootRequired"] = "false"
			return &Result{Outcome: "no_change", Reason: "no_reboot_required", Observed: obs,
				Detail: "this computer reports no reboot required, so it was not rebooted"}
		}
	}
	if f.Scheduled == nil {
		return &Result{Outcome: "not_executed", Reason: "shutdown_state_unknown", Observed: obs,
			Detail: "this computer cannot tell whether a shutdown is already pending, so it was not rebooted"}
	}
	if *f.Scheduled {
		return &Result{Outcome: "failed", Reason: "reboot_already_scheduled", Observed: obs,
			Detail: "a shutdown or reboot is already pending on this computer; nothing was changed"}
	}
	if rec, ok := ReadRebootRecord(o.StateDir); ok && rec.JobID != p.JobID {
		obs["pendingJob"] = rec.JobID
		return &Result{Outcome: "refused", Reason: "reboot_in_flight", Observed: obs,
			Detail: "an earlier reboot by this worker has not been checked yet; one reboot at a time"}
	}
	if !rp.IgnoreSessions {
		n, src, err := o.LinuxOps.Sessions()
		if err != nil {
			obs["sessions"] = "unknown"
			return &Result{Outcome: "not_executed", Reason: "session_state_unknown", Observed: obs,
				Detail: "could not tell whether anyone is logged in (" + trim(err.Error()) + "), so the computer was not rebooted"}
		}
		if n > 0 {
			obs["sessions"] = strconv.Itoa(n)
			obs["sessionSource"] = src
			return &Result{Outcome: "not_executed", Reason: "users_logged_in", Observed: obs,
				Detail: strconv.Itoa(n) + " session(s) are logged in on this computer, so the reboot was deferred"}
		}
	}
	return nil
}

func rebootLinux(p *Plan, o Options) Result {
	r := started(o)
	rp, ok := ParseRebootParams(p.Params)
	if !ok {
		r.Outcome, r.Reason, r.Detail = "refused", "params_not_allowed", "the reboot parameters are not allowed"
		return r
	}
	f := o.LinuxOps.RebootFacts()
	if f.BootID == "" {
		r.Outcome, r.Reason, r.Detail = "not_executed", "boot_id_unreadable", "this computer's boot id cannot be read, so a reboot could not be checked afterwards; it was not rebooted"
		return r
	}
	if rp.IgnoreSessions {
		r.Observed["sessionOverride"] = "true"
		if n, _, err := o.LinuxOps.Sessions(); err == nil {
			r.Observed["sessions"] = strconv.Itoa(n)
		} else {
			r.Observed["sessions"] = "unknown"
		}
	} else {
		r.Observed["sessions"] = "0"
	}
	at := o.now().Add(time.Duration(rp.GraceMinutes) * time.Minute).UTC()
	units := append([]string{}, rp.RequiredUnits...)
	sort.Strings(units)
	rec := LinuxRebootRecord{JobID: p.JobID, BootIDBefore: f.BootID, KernelBefore: f.Kernel, ExpectedKernel: rp.ExpectedKernel,
		RequiredUnits: units, ScheduledFor: at.Format(time.RFC3339), RecordedAt: o.now().UTC().Format(time.RFC3339)}
	// The record first: a reboot this worker cannot check afterwards is never scheduled.
	if err := WriteRebootRecord(o.StateDir, rec); err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "record_failed", "the reboot could not be recorded for checking afterwards, so it was not scheduled: "+trim(err.Error())
		return r
	}
	journalStep(o, p, "scheduling")
	if err := o.LinuxOps.ScheduleReboot(rp.GraceMinutes); err != nil {
		_ = ClearRebootRecord(o.StateDir)
		r.Outcome, r.Reason, r.Detail = "failed", "schedule_failed", trim(err.Error())
		return r
	}
	r.Observed["bootIdBefore"] = f.BootID
	r.Observed["kernelBefore"] = trimTo(f.Kernel, 64)
	if f.NewestInstalled != nil {
		r.Observed["newestInstalled"] = trimTo(*f.NewestInstalled, 64)
	}
	switch {
	case f.Required == nil:
		r.Observed["rebootRequired"] = "unknown"
	case *f.Required:
		r.Observed["rebootRequired"] = "true"
	default:
		r.Observed["rebootRequired"] = "false"
	}
	r.Observed["basis"] = rp.Basis
	r.Observed["scheduledFor"] = rec.ScheduledFor
	r.Observed["graceMinutes"] = strconv.Itoa(rp.GraceMinutes)
	r.Outcome = "succeeded"
	r.Detail = "the reboot is scheduled with a " + strconv.Itoa(rp.GraceMinutes) + "-minute warning; the worker checks the computer after it comes back"
	return r
}

func rebootLinuxInterrupted(_ map[string]any, o Options) map[string]string {
	out := map[string]string{"note": "a reboot may have been scheduled; the worker checks the computer against its record"}
	if o.LinuxOps != nil {
		out["bootIdNow"] = o.LinuxOps.RebootFacts().BootID
	}
	return out
}

// ── After the reboot ────────────────────────────────────────────────────────

// RebootCheckSchema and RebootCheckPrefix: the signed statement the worker
// sends after a reboot it scheduled (linuxworker/rebootcheck.go), verified by
// the portal under the key pinned for this computer (linux-reboot.ts).
const (
	RebootCheckSchema = "rem0te-linux-reboot-check/1"
	RebootCheckPrefix = "rem0te-device-linux-reboot-check-v1\n"
	// RebootGraceAfter: how long after the scheduled time an unchanged boot
	// id is still waited for before it is reported as "did not reboot".
	RebootGraceAfter = 15 * time.Minute
	// MaxSettleChecks: polls a required unit may still be starting before it counts as not active.
	MaxSettleChecks = 5
)

// UnitCheck is one required unit's state after the reboot.
type UnitCheck struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// RebootCheck is the statement. Failures are this worker's own reading;
// the portal decides again from the facts.
type RebootCheck struct {
	Schema          string      `json:"schema"`
	EndpointID      string      `json:"endpointId"`
	Identity        string      `json:"identity"`
	JobID           string      `json:"jobId"`
	CheckedAt       string      `json:"checkedAt"`
	ScheduledFor    string      `json:"scheduledFor"`
	BootIDBefore    string      `json:"bootIdBefore"`
	BootIDNow       string      `json:"bootIdNow"`
	Rebooted        bool        `json:"rebooted"`
	KernelBefore    string      `json:"kernelBefore"`
	KernelRunning   string      `json:"kernelRunning"`
	ExpectedKernel  *string     `json:"expectedKernel"`
	NewestInstalled *string     `json:"newestInstalled"`
	PM              string      `json:"pm"`
	PMDbOK          *bool       `json:"pmDbOk"`
	ScanErrors      []string    `json:"scanErrors"`
	Units           []UnitCheck `json:"units"`
	Verified        bool        `json:"verified"`
	Failures        []string    `json:"failures"`
}

// RebootFailures decides a check: empty means verified. Unknown fails:
// an unreadable boot id, an unknown database check or a unit whose state
// cannot be read is never "fine".
func RebootFailures(c RebootCheck) []string {
	f := []string{}
	switch {
	case c.BootIDNow == "":
		f = append(f, "boot_id_unreadable")
	case c.BootIDNow == c.BootIDBefore || !c.Rebooted:
		f = append(f, "boot_id_unchanged")
	}
	if c.ExpectedKernel != nil && *c.ExpectedKernel != "" && c.KernelRunning != *c.ExpectedKernel {
		f = append(f, "kernel_mismatch")
	}
	switch {
	case c.PMDbOK == nil:
		f = append(f, "pm_db_unknown")
	case !*c.PMDbOK:
		f = append(f, "pm_db_unhealthy")
	}
	for _, e := range c.ScanErrors {
		if e == linuxpkg.ErrPMDbUnhealthy && (c.PMDbOK == nil || *c.PMDbOK) {
			f = append(f, "pm_db_unhealthy")
		}
	}
	for _, u := range c.Units {
		if u.State != "active" {
			f = append(f, "unit_not_active:"+u.Name)
		}
	}
	return f
}

// BuildRebootCheck reads the computer for a recorded reboot. ok is false
// while it is too early to say: the boot id has not changed and the reboot
// is not yet overdue, or a required unit is still starting.
func BuildRebootCheck(rec LinuxRebootRecord, ops LinuxOps, endpointID, identity string, now time.Time) (RebootCheck, bool) {
	pb := ops.PostBoot()
	c := RebootCheck{Schema: RebootCheckSchema, EndpointID: endpointID, Identity: strings.ToLower(identity), JobID: rec.JobID,
		CheckedAt: now.UTC().Format(time.RFC3339), ScheduledFor: rec.ScheduledFor, BootIDBefore: rec.BootIDBefore, BootIDNow: pb.BootID,
		KernelBefore: rec.KernelBefore, KernelRunning: trimTo(pb.Kernel, 64), NewestInstalled: pb.NewestInstalled, PM: string(pb.PM), PMDbOK: pb.PMDbOK,
		ScanErrors: append([]string{}, pb.Errors...), Units: []UnitCheck{}}
	if rec.ExpectedKernel != "" {
		k := rec.ExpectedKernel
		c.ExpectedKernel = &k
	}
	c.Rebooted = pb.BootID != "" && pb.BootID != rec.BootIDBefore
	if !c.Rebooted {
		due, err := time.Parse(time.RFC3339, rec.ScheduledFor)
		if err == nil && now.Before(due.Add(RebootGraceAfter)) {
			return c, false
		}
	} else {
		settling := false
		for _, u := range rec.RequiredUnits {
			st := ops.UnitState(u)
			if (st == "activating" || st == "reloading" || st == "deactivating") && rec.Checks < MaxSettleChecks {
				settling = true
			}
			c.Units = append(c.Units, UnitCheck{Name: u, State: st})
		}
		if settling {
			return c, false
		}
	}
	c.Failures = RebootFailures(c)
	c.Verified = len(c.Failures) == 0
	return c, true
}
