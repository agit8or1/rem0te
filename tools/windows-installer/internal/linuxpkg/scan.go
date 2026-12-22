package linuxpkg

import (
	"context"
	"sort"
	"strings"
	"time"
)

// ScanOptions are what the worker knows and the machine does not.
type ScanOptions struct {
	EndpointID string
	Identity   string
	// Refresh runs the repository refresh first. A scan never refreshes
	// unless asked: refreshing is linux.packages.refresh@1.
	Refresh bool
	Now     func() time.Time
}

// Scan builds a rem0te-linux-scan/1 statement, unsigned. On an environment
// the library does not manage it still reports what it detected, with the
// limitations in errors and every package fact unknown.
func Scan(ctx context.Context, s System, r Runner, o ScanOptions) ScanStatement {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	det := Detect(ctx, s, r)
	st := ScanStatement{
		Schema: ScanSchema, EndpointID: o.EndpointID, Identity: o.Identity,
		ScannedAt: now().UTC().Format("2006-01-02T15:04:05Z"),
		OS:        det.OS, Arch: det.Arch,
		Kernel:  KernelInfo{Running: det.Kernel},
		Virt:    det.Virt,
		Proxmox: det.Proxmox,
		PM:      PMInfo{Kind: det.PM, Version: det.PMVersion},
		Refresh: RefreshInfo{Errors: []string{}},
		Updates: []Update{}, Holds: []Hold{},
		Reboot:       RebootInfo{Mechanism: "none"},
		AutoUpdaters: []AutoUpdater{},
		Health:       Health{PMLock: LockUnknown},
		Errors:       append([]ScanError{}, det.Limitations...),
	}
	if t, ok := readText(s, "/proc/sys/kernel/random/boot_id"); ok {
		st.BootID = strings.TrimSpace(t)
	}
	if t, ok := readText(s, "/proc/uptime"); ok {
		if f := strings.Fields(t); len(f) > 0 {
			if i := strings.IndexByte(f[0], '.'); i > 0 {
				f[0] = f[0][:i]
			}
			if n, ok := atoi64(f[0]); ok {
				st.UptimeSec = n
			}
		}
	}
	if st.Virt.Container == nil || !*st.Virt.Container {
		st.Kernel.NewestInstalled = newestModules(s)
	}
	env := Env{Sys: s, Run: r, Det: det, Now: now}
	a, err := NewAdapter(env)
	if err != nil {
		st.Health = ReadHealth(ctx, s, nil)
		st.Reboot.Reason = ptr("not assessed: " + err.Error())
		return st
	}
	st.PM.Caps = a.Caps()
	lock := ProbeLocks(s, a.LockFiles())
	if lock.State == LockHeld {
		st.Errors = append(st.Errors, ScanError{ErrPMLocked, "held: " + lock.Holder})
	} else if lock.State == LockUnknown {
		st.Errors = append(st.Errors, ScanError{ErrLockUnknown, "could not read " + lock.Holder})
	}
	if o.Refresh {
		st.Refresh = a.Refresh(ctx)
		if st.Refresh.OK != nil && !*st.Refresh.OK {
			st.Errors = append(st.Errors, ScanError{ErrRefreshFailed, strings.Join(capLines(append([]string{}, st.Refresh.Errors...), 3), "; ")})
		}
	}
	ups, errs := a.Upgradable(ctx)
	if ups != nil {
		st.Updates = ups
	}
	st.Errors = append(st.Errors, errs...)
	if hs, herr := a.Holds(ctx); herr == nil {
		st.Holds = hs
	}
	st.Reboot = a.Reboot(ctx)
	if st.Reboot.Required == nil {
		reason := "unknown"
		if st.Reboot.Reason != nil {
			reason = *st.Reboot.Reason
		}
		st.Errors = append(st.Errors, ScanError{ErrRebootUnknown, reason})
	}
	svcs, serr := a.RestartServices(ctx)
	st.RestartServices = svcs
	if serr != nil {
		st.Errors = append(st.Errors, *serr)
	}
	st.AutoUpdaters = AutoUpdaters(ctx, env)
	st.Health = ReadHealth(ctx, s, a)
	if st.Health.RootFreeBytes == nil {
		st.Errors = append(st.Errors, ScanError{ErrDiskUnknown, "free space on / could not be read"})
	}
	st.Errors = dedupeErrors(st.Errors)
	return st
}

func dedupeErrors(es []ScanError) []ScanError {
	seen := map[ScanError]bool{}
	out := []ScanError{}
	for _, e := range es {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
