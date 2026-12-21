package linuxpkg

import (
	"context"
	"regexp"
	"sort"
	"strings"
)

// Competing automatic updaters: something else on the machine that installs
// packages on its own schedule. They are reported, never stopped or
// disabled; an active one stops an install (Preflight).

var (
	unattendedOnRE = regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]*)"\s*;`)
	apkCronRE      = regexp.MustCompile(`\bapk\b[^\n]*\b(upgrade|-U\s+upgrade|update\s*&&\s*apk\s+upgrade)\b`)
)

// processNames lists the names (/proc/<pid>/comm) of running processes,
// or nil when /proc cannot be read.
func processNames(s System) map[string]bool {
	ents, err := s.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, e := range ents {
		if e == "" || !isDigit(e[0]) {
			continue
		}
		if t, ok := readText(s, "/proc/"+e+"/comm"); ok {
			out[strings.TrimSpace(t)] = true
		}
	}
	return out
}

// systemdUnit asks systemctl whether a unit is enabled, and whether it (for
// a timer, the service it starts) is running now. present is false when the
// unit does not exist.
func systemdUnit(ctx context.Context, e Env, unit string) (enabled, active *bool, present bool) {
	res, err := e.run(ctx, ToolSystemctl, "is-enabled", unit)
	if err != nil || res.Err != nil {
		return nil, nil, true
	}
	st := strings.TrimSpace(string(res.Stdout))
	switch st {
	case "enabled", "enabled-runtime", "alias", "indirect", "generated", "linked", "linked-runtime":
		enabled = ptr(true)
	case "disabled", "masked", "masked-runtime", "static":
		enabled = ptr(false)
	case "not-found", "":
		if res.Exit != 0 {
			return nil, nil, false
		}
	}
	// An armed timer is "active" without anything running: whether the
	// updater is running now is its service's state.
	svc := unit
	if strings.HasSuffix(unit, ".timer") {
		svc = strings.TrimSuffix(unit, ".timer") + ".service"
	}
	res, err = e.run(ctx, ToolSystemctl, "is-active", svc)
	if err == nil && res.Err == nil {
		switch strings.TrimSpace(string(res.Stdout)) {
		case "active", "activating", "reloading", "refreshing":
			active = ptr(true)
		case "inactive", "failed", "deactivating", "maintenance":
			active = ptr(false)
		}
	}
	return enabled, active, true
}

// AutoUpdaters lists the automatic updaters this family has, with whether
// each is enabled and running now (nil where that cannot be told).
func AutoUpdaters(ctx context.Context, e Env) []AutoUpdater {
	procs := processNames(e.Sys)
	running := func(names ...string) *bool {
		if procs == nil {
			return nil
		}
		for _, n := range names {
			if procs[n] {
				return ptr(true)
			}
		}
		return ptr(false)
	}
	var out []AutoUpdater
	units := func(names ...string) {
		if !e.Det.Systemd || !HasTool(e.Sys, ToolSystemctl) {
			return
		}
		for _, u := range names {
			en, ac, present := systemdUnit(ctx, e, u)
			if present {
				out = append(out, AutoUpdater{Name: u, Enabled: en, Active: ac})
			}
		}
	}
	switch e.Det.OS.Family {
	case FamilyDebian:
		if exists(e.Sys, "/usr/bin/unattended-upgrade") {
			en := ptr(false)
			if ns, err := e.Sys.ReadDir("/etc/apt/apt.conf.d"); err == nil {
				for _, n := range ns {
					if t, ok := readText(e.Sys, "/etc/apt/apt.conf.d/"+n); ok {
						if m := unattendedOnRE.FindStringSubmatch(t); m != nil {
							en = ptr(m[1] != "0" && m[1] != "")
						}
					}
				}
			} else {
				en = nil
			}
			// comm is cut to 15 characters: unattended-upgrade is "unattended-upgr".
			out = append(out, AutoUpdater{Name: "unattended-upgrades", Enabled: en, Active: running("unattended-upgr")})
		}
		units("apt-daily.timer", "apt-daily-upgrade.timer")
	case FamilyRHEL:
		units("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf-automatic-download.timer", "dnf5-automatic.timer")
		if a := running("dnf-automatic"); a != nil && *a {
			out = append(out, AutoUpdater{Name: "dnf-automatic", Enabled: nil, Active: a})
		}
	case FamilySUSE:
		units("transactional-update.timer")
		for _, d := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d"} {
			ns, err := e.Sys.ReadDir(d)
			if err != nil {
				continue
			}
			for _, n := range ns {
				if strings.Contains(n, "online_update") {
					out = append(out, AutoUpdater{Name: "yast2-online-update (" + d + "/" + n + ")", Enabled: ptr(true), Active: running("online_update")})
				}
			}
		}
	case FamilyAlpine:
		found := false
		readable := false
		for _, d := range []string{"/etc/periodic/15min", "/etc/periodic/hourly", "/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly"} {
			ns, err := e.Sys.ReadDir(d)
			if err != nil {
				continue
			}
			readable = true
			for _, n := range ns {
				if t, ok := readText(e.Sys, d+"/"+n); ok && apkCronRE.MatchString(t) {
					found = true
				}
			}
		}
		if t, ok := readText(e.Sys, "/etc/crontabs/root"); ok {
			readable = true
			if apkCronRE.MatchString(t) {
				found = true
			}
		}
		var en *bool
		if readable {
			en = ptr(found)
		}
		out = append(out, AutoUpdater{Name: "apk (cron)", Enabled: en, Active: running("apk")})
	}
	units("packagekit.service")
	if a := running("packagekitd"); a != nil && *a {
		seen := false
		for i := range out {
			if out[i].Name == "packagekit.service" {
				out[i].Active = a
				seen = true
			}
		}
		if !seen {
			out = append(out, AutoUpdater{Name: "packagekit", Active: a})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if out == nil {
		out = []AutoUpdater{}
	}
	return out
}
