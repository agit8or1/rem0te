package linuxpkg

import (
	"context"
	"testing"
)

func TestParseOSReleaseIsData(t *testing.T) {
	kv := ParseOSRelease("# comment\nID=\"debian\"\nNAME='It''s'\nPRETTY_NAME=\"A \\\"quoted\\\" \\$(rm -rf /) name\"\nBAD KEY=x\nlower=x\nVERSION_ID=12\nEMPTY=\n")
	if kv["ID"] != "debian" || kv["VERSION_ID"] != "12" || kv["PRETTY_NAME"] != `A "quoted" $(rm -rf /) name` {
		t.Fatalf("%#v", kv)
	}
	if _, ok := kv["lower"]; ok {
		t.Fatal("os-release keys are upper case")
	}
	if _, ok := kv["BAD KEY"]; ok {
		t.Fatal("a key with a space was read")
	}
}

func TestFamilies(t *testing.T) {
	cases := map[string]Family{"debian": FamilyDebian, "ubuntu": FamilyDebian, "rocky": FamilyRHEL, "almalinux": FamilyRHEL, "rhel": FamilyRHEL, "fedora": FamilyRHEL, "centos": FamilyRHEL,
		"opensuse-leap": FamilySUSE, "sles": FamilySUSE, "alpine": FamilyAlpine, "arch": FamilyUnknown, "gentoo": FamilyUnknown}
	for id, f := range cases {
		if got := FamilyOf(id, nil); got != f {
			t.Errorf("%s: %s, want %s", id, got, f)
		}
	}
	if FamilyOf("ol", []string{"fedora"}) != FamilyRHEL || FamilyOf("linuxmint", []string{"ubuntu", "debian"}) != FamilyDebian {
		t.Error("ID_LIKE not used")
	}
}

// Every recorded os-release (testdata/<distro>/root, from the official
// images) is read as the image's own distribution.
func TestRecordedOSReleases(t *testing.T) {
	for dir, want := range map[string][3]string{
		"debian12":   {"debian", "12", "debian"},
		"rocky9":     {"rocky", "9.9", "rhel"},
		"fedora45":   {"fedora", "45", "rhel"},
		"leap156":    {"opensuse-leap", "15.6", "suse"},
		"alpine325":  {"alpine", "3.25.1", "alpine"},
		"ubuntu2404": {"ubuntu", "24.04", "debian"},
		"ubuntu2204": {"ubuntu", "22.04", "debian"},
		"alma9":      {"almalinux", "9.9", "rhel"},
	} {
		sys, _ := loadScenario(t, dir)
		o, ok := DetectOS(sys)
		if !ok || o.ID != want[0] || o.VersionID != want[1] || string(o.Family) != want[2] {
			t.Errorf("%s: %+v", dir, o)
		}
	}
}

func TestUnsupportedEnvironmentsSayWhy(t *testing.T) {
	st, run := scanScenario(t, "centos7", true)
	noMisses(t, run)
	if st.PM.Kind != PMYum || !hasErr(st.Errors, ErrUnsupported) || len(st.Updates) != 0 || st.Reboot.Required != nil || st.Refresh.OK != nil {
		t.Fatalf("centos7: %+v", st)
	}
	st, run = scanScenario(t, "unknown-distro", true)
	noMisses(t, run)
	if st.OS.Family != FamilyUnknown || st.PM.Kind != PMNone || !hasErr(st.Errors, ErrUnsupported) || !hasErr(st.Errors, ErrNoPackageManager) || st.Arch != "aarch64" {
		t.Fatalf("unknown: %+v", st)
	}
	if st.Health.PMLock != LockUnknown {
		t.Fatalf("lock of no package manager is unknown, never free: %+v", st.Health)
	}
	sys := newMemSys()
	d := Detect(context.Background(), sys, &fakeRunner{cmds: map[string]*fixtureCmd{}, calls: map[string]int{}})
	if d.Supported() || d.Virt.Kind != "unknown" || d.Virt.Container != nil || d.Arch != "unknown" {
		t.Fatalf("an empty machine: %+v", d)
	}
}

func TestVirtFallbacks(t *testing.T) {
	r := &fakeRunner{cmds: map[string]*fixtureCmd{}, calls: map[string]int{}}
	sys := newMemSys()
	sys.addFile("/proc/1/environ", []byte("container=lxc\x00"))
	sys.addFile("/proc/self/uid_map", []byte("0 0 4294967295\n"))
	v := DetectVirt(context.Background(), sys, r)
	if v.Kind != "lxc" || !*v.Container || v.Privileged == nil || !*v.Privileged {
		t.Fatalf("privileged lxc: %+v", v)
	}
	sys = newMemSys()
	sys.addFile("/proc/self/cgroup", []byte("0::/lxc.payload.101/init.scope\n"))
	sys.addFile("/proc/self/uid_map", []byte("0 100000 65536\n"))
	v = DetectVirt(context.Background(), sys, r)
	if v.Kind != "lxc" || !*v.Container || *v.Privileged {
		t.Fatalf("unprivileged lxc from cgroup: %+v", v)
	}
	sys = newMemSys()
	sys.addFile("/proc/1/environ", []byte("HOME=/\x00"))
	sys.addFile("/sys/class/dmi/id/sys_vendor", []byte("Xen\n"))
	v = DetectVirt(context.Background(), sys, r)
	if v.Kind != "xen" || *v.Container || v.Privileged != nil {
		t.Fatalf("xen: %+v", v)
	}
	sys = newMemSys()
	sys.addFile("/sys/class/dmi/id/sys_vendor", []byte("Dell Inc.\n"))
	v = DetectVirt(context.Background(), sys, r)
	if v.Kind != "none" || v.Container != nil {
		t.Fatalf("bare metal with PID 1 unreadable: container unknown: %+v", v)
	}
}
