package linuxpkg

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// linux.rustdesk.reinstall's install (0.315.1, ra.linux-reinstall): APT's
// own argv on the verified file, a simulation first that may only install or
// replace RustDesk and add new packages, and the package database after.
// Transcribed APT 2.6 / dpkg 1.21 output, written here; nothing was installed.

const rdDeb = "/var/lib/rem0te-worker/rustdesk-package/rustdesk-1.4.9-x86_64.deb"

func rdRunner(t *testing.T, sim, dpkgAfter string, runExit int) (*memSys, *fakeRunner) {
	t.Helper()
	dir := t.TempDir()
	w := func(n, s string) { _ = os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600) }
	w("sim.txt", sim)
	w("dpkg.txt", dpkgAfter)
	w("empty.txt", "")
	sys := newMemSys()
	sys.tools["/usr/bin/apt-get"] = true
	sys.tools["/usr/bin/dpkg-query"] = true
	run := &fakeRunner{cmds: map[string]*fixtureCmd{}, dir: map[string]string{}, calls: map[string]int{}}
	add := func(argv string, fc *fixtureCmd) { run.cmds[argv] = fc; run.dir[argv] = dir }
	add("/usr/bin/apt-get -s -q install --reinstall "+rdDeb, &fixtureCmd{Out: "sim.txt"})
	add("/usr/bin/apt-get -y -q --no-remove install --reinstall "+rdDeb, &fixtureCmd{Out: "empty.txt", Exit: runExit})
	add("/usr/bin/dpkg-query -W --showformat=${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\t${Essential}\\t${Priority}\\n", &fixtureCmd{Out: "dpkg.txt"})
	return sys, run
}

const rdSimOK = "Reading package lists...\nThe following NEW packages will be installed:\n  libxdo3\nThe following packages will be upgraded:\n  rustdesk\nInst libxdo3 (1:3.20160805.1-5 Debian:12.5/stable [amd64])\nInst rustdesk [1.4.8] (1.4.9 local-deb [amd64])\nConf libxdo3 (1:3.20160805.1-5 Debian:12.5/stable [amd64])\nConf rustdesk (1.4.9 local-deb [amd64])\n"

func TestInstallRustdeskDebInstallsAndVerifies(t *testing.T) {
	sys, run := rdRunner(t, rdSimOK, "ii \trustdesk\tamd64\t1.4.9\tno\toptional\n", 0)
	got, err := InstallRustdeskDeb(context.Background(), sys, run, rdDeb, "1.4.9")
	if err != nil || got != "1.4.9" {
		t.Fatalf("%q %v", got, err)
	}
	var changed []string
	for _, c := range run.ran {
		if c.Install {
			changed = append(changed, strings.Join(c.Argv(), " "))
		}
	}
	if strings.Join(changed, "|") != "/usr/bin/apt-get -y -q --no-remove install --reinstall "+rdDeb {
		t.Fatalf("ran %v", changed)
	}
}

func TestInstallRustdeskDebRefusesWhatIsNotTheVerifiedPackage(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct{ sim, dpkg, path, version, want string; exit int }{
		"a removal":             {rdSimOK + "Remv xdotool [1:3.20160805.1-5]\n", "", rdDeb, "1.4.9", ErrSimulationRemoves, 0},
		"an upgrade of another": {rdSimOK + "Inst libc6 [2.36-9] (2.36-9+deb12u7 Debian:12.5/stable [amd64])\n", "", rdDeb, "1.4.9", ErrSimulationOp, 0},
		"no RustDesk":           {"Inst libxdo3 (1:3.20160805.1-5 Debian:12.5/stable [amd64])\n", "", rdDeb, "1.4.9", ErrSimulationOp, 0},
		"another path":          {rdSimOK, "", "/tmp/rustdesk-1.4.9-x86_64.deb/../x", "1.4.9", ErrInvalidToken, 0},
		"another version":       {rdSimOK, "", rdDeb, "1.4.8", ErrInvalidToken, 0},
		"apt fails":             {rdSimOK, "ii \trustdesk\tamd64\t1.4.8\tno\toptional\n", rdDeb, "1.4.9", ErrPMFailed, 100},
		"not verified":          {rdSimOK, "ii \trustdesk\tamd64\t1.4.8\tno\toptional\n", rdDeb, "1.4.9", ErrVerificationFailed, 0},
	} {
		sys, run := rdRunner(t, c.sim, c.dpkg, c.exit)
		_, err := InstallRustdeskDeb(ctx, sys, run, c.path, c.version)
		if err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if c.want != ErrPMFailed && c.want != ErrVerificationFailed {
			for _, r := range run.ran {
				if r.Install {
					t.Fatalf("%s: refused but ran %v", name, r.Argv())
				}
			}
		}
	}
	sys := newMemSys()
	if _, err := InstallRustdeskDeb(ctx, sys, &fakeRunner{}, rdDeb, "1.4.9"); err == nil || !strings.HasPrefix(err.Error(), ErrNotSupportedByPM) {
		t.Fatalf("without APT: %v", err)
	}
}
