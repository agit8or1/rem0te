package linuxpkg

import (
	"context"
	"strings"
	"testing"
)

// linux.software.install@1 and uninstall@1 (0.315, pm.linux-new-package-install)
// over testdata/debian12/worker/software, transcribed by hand from APT and
// dpkg's output formats (not recorded; testdata/README.md).

func TestChangeInstallsANewPackageAtItsEditionAndVerifies(t *testing.T) {
	tx, _, run := txnEnv(t, "debian12/worker/software")
	out := tx.Change(context.Background(), ChangeInstall, "htop", "3.2.2-2")
	if out.Outcome != "succeeded" || out.Verified == nil || !*out.Verified {
		t.Fatalf("install: %+v", out)
	}
	if got := strings.Join(changed(run), " | "); got != "/usr/bin/apt-get -y -q --no-remove install htop=3.2.2-2" {
		t.Fatalf("ran: %s", got)
	}
	if strings.Join(out.Changes, ",") != "install htop 3.2.2-2,install libnl-3-200 3.7.0-0.2+b1" || out.Before[0].Version != nil || *out.After[0].Version != "3.2.2-2" {
		t.Fatalf("changes %v before %+v after %+v", out.Changes, out.Before, out.After)
	}
}

func TestChangeRefusesWhatIsNotExactlyThePlan(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ op, name, edition, want string }{
		{ChangeInstall, "curl", "7.88.1-10+deb12u8", ErrSimulationOp},        // would upgrade libssl3
		{ChangeInstall, "htop", "3.2.2-1", ErrSimulationFailed},              // no such edition
		{ChangeInstall, "openssl", "3.0.15-1~deb12u1", ErrAlreadyInstalled},  // the update path's
		{ChangeInstall, "linux-image-amd64", "6.1.90-1", ErrPackageProtected}, // a kernel
		{ChangeInstall, "rustdesk", "1.4.0", ErrPackageProtected},
		{ChangeRemove, "libssl3", "3.0.14-1~deb12u2", ErrChangeTooWide},       // openssl depends on it
		{ChangeRemove, "nginx", "1.22.1-9", ErrPackageHeld},
		{ChangeRemove, "tzdata", "2024a-0+deb12u1", ErrPackageNeeded}, // Priority: required
		{ChangeRemove, "dpkg", "1.21.22", ErrPackageProtected},
		{ChangeRemove, "libc6", "2.36-9+deb12u4", ErrPackageProtected},
		{ChangeRemove, "docker-ce-cli", "5:26.1.2-1~debian.12~bookworm", ErrEditionChanged},
		{ChangeRemove, "htop", "3.2.2-2", ErrNotInstalled},
		{ChangeInstall, "htop", "-rf", ErrInvalidToken},
		{"purge", "htop", "3.2.2-2", ErrInvalidToken},
	} {
		tx, _, run := txnEnv(t, "debian12/worker/software")
		out := tx.Change(ctx, c.op, c.name, c.edition)
		if out.Outcome != "refused" || out.Reason != c.want {
			t.Fatalf("%s %s %s: want refused %s, got %s %s (%s)", c.op, c.name, c.edition, c.want, out.Outcome, out.Reason, out.Detail)
		}
		if ch := changed(run); len(ch) != 0 {
			t.Fatalf("%s %s: refused but ran %v", c.op, c.name, ch)
		}
	}
}

func TestChangeRemovesExactlyTheNamedPackage(t *testing.T) {
	tx, _, run := txnEnv(t, "debian12/worker/software/remove")
	out := tx.Change(context.Background(), ChangeRemove, "docker-ce-cli", "5:26.1.3-1~debian.12~bookworm")
	if out.Outcome != "succeeded" || out.Verified == nil || !*out.Verified || out.After[0].Version != nil {
		t.Fatalf("remove: %+v", out)
	}
	if got := strings.Join(changed(run), " | "); got != "/usr/bin/apt-get -y -q remove docker-ce-cli" {
		t.Fatalf("ran: %s", got)
	}
}

func TestChangeAllowedIsExact(t *testing.T) {
	ins := ChangeSim{Installs: []SimOp{{Op: "install", Name: "htop", To: "3.2.2-2"}, {Op: "install", Name: "grub-common", To: "2.06-13"}}}
	if code, _ := ChangeAllowed(PMApt, ChangeInstall, "htop", "3.2.2-2", false, ins); code != ErrPackageProtected {
		t.Fatalf("a protected new dependency: %s", code)
	}
	if code, _ := ChangeAllowed(PMApt, ChangeInstall, "htop", "3.2.2-3", false, ChangeSim{Installs: ins.Installs[:1]}); code != ErrCandidateChanged {
		t.Fatalf("another edition: %s", code)
	}
	if code, _ := ChangeAllowed(PMApt, ChangeRemove, "htop", "3.2.2-2", false, ChangeSim{Removals: []string{"htop"}, Installs: ins.Installs[:1]}); code != ErrChangeTooWide {
		t.Fatalf("a removal that installs: %s", code)
	}
	if code, _ := ChangeAllowed(PMApt, ChangeRemove, "htop", "3.2.2-2", false, ChangeSim{Removals: []string{"htop"}}); code != "" {
		t.Fatalf("exactly the package: %s", code)
	}
	if code, _ := ChangeAllowed(PMApt, ChangeInstall, "htop", "3.2.2-2", false, ChangeSim{Installs: ins.Installs[:1], Removals: []string{"x"}}); code != ErrSimulationRemoves {
		t.Fatalf("an install that removes: %s", code)
	}
}

func TestChangeArgvPerPackageManager(t *testing.T) {
	p, err := NewPkgSpec("htop", "3.2.2-2", "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[PMKind][2]string{
		PMApt:    {"apt-get -y -q --no-remove install htop=3.2.2-2", "apt-get -y -q remove htop"},
		PMDnf4:   {"dnf -y install htop-3.2.2-2", "dnf -y remove htop-3.2.2-2"},
		PMDnf5:   {"dnf5 -y install htop-3.2.2-2", "dnf5 -y remove htop-3.2.2-2"},
		PMZypper: {"zypper --non-interactive --no-refresh install htop=3.2.2-2", "zypper --non-interactive --no-refresh remove htop"},
	}
	for pm, w := range want {
		for i, op := range []string{ChangeInstall, ChangeRemove} {
			tool, args, err := changeArgs(pm, op, p, false)
			if err != nil || string(tool)+" "+strings.Join(args, " ") != w[i] {
				t.Fatalf("%s %s: %s %v %v", pm, op, tool, args, err)
			}
			if _, sargs, _ := changeArgs(pm, op, p, true); strings.Contains(strings.Join(sargs, " "), "-y ") {
				t.Fatalf("%s %s: a simulation never says yes: %v", pm, op, sargs)
			}
		}
	}
	if _, _, err := changeArgs(PMApk, ChangeInstall, p, false); err == nil {
		t.Fatal("APK is refused")
	}
}

func TestNeverChanged(t *testing.T) {
	for _, n := range []string{"systemd", "libc6", "rustdesk", "rem0te-linux-worker", "linux-image-amd64", "apt", "grub-pc", "openssh-server", "sudo"} {
		if !NeverChanged(PMApt, n, false) {
			t.Fatalf("%s must be protected", n)
		}
	}
	for _, n := range []string{"htop", "curl", "docker-ce-cli", "nginx"} {
		if NeverChanged(PMApt, n, false) {
			t.Fatalf("%s is not protected", n)
		}
	}
	if !NeverChanged(PMApt, "pve-manager", true) || !NeverChanged(PMDnf5, "kernel-core", false) {
		t.Fatal("Proxmox VE and rpm kernels are protected")
	}
}
