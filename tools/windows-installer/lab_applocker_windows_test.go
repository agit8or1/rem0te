//go:build windows && labwindows

package main

// The Windows lab for windows.applocker.apply@1 (0.269, §272,
// sec.application-control), on a disposable GitHub runner (REM0TE_LAB=1).
// The write operation is inspected without applying a policy.
//
// What it would prove on real Windows, and only this:
//   - the agent's AppLocker host reads the local and effective policy
//     (Get-AppLockerPolicy through System32's PowerShell 5.1), the MDM
//     groupings folder and the AppLocker Group Policy history as the
//     runner's account;
//   - the read-back parser and canonical form accept what Windows writes;
//   - DecideAppLocker decides on the portal's own composition
//     (internal/action/testdata/applocker-minimal.xml) without writing.
//
// It writes only temporary test files. No policy is set and the Application Identity service
// is not touched. What it does NOT prove: that Set-AppLockerPolicy accepts
// the composed XML, that read-back then matches, that audit events are
// logged or that enforcement blocks anything. Those need a lab computer
// (sec.application-control-windows-validation).

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func TestLabAppLockerDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "security/application-control")
	// Hosted Windows runners use short aliases such as RUNNER~1. Expand
	// only the fixture root. The production path alphabet still excludes ~.
	root, err := windows.UTF16PtrFromString(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 32768)
	size, err := windows.GetLongPathName(root, &buf[0], uint32(len(buf)))
	if err != nil || size == 0 || size >= uint32(len(buf)) {
		t.Fatalf("expand Windows lab root: size=%d, err=%v", size, err)
	}
	h := winAppLocker{stateDir: windows.UTF16ToString(buf[:size])}
	// Inspect the write command without starting it or changing any policy.
	ctx := context.Background()
	staging := filepath.Join(h.stateDir, "actions", "applocker")
	if err := os.MkdirAll(staging, 0700); err != nil {
		t.Fatal(err)
	}
	var args []string
	for _, path := range []string{
		filepath.Join(staging, "first.xml"),
		filepath.Join(staging, "second (2).xml"),
		filepath.Join(h.stateDir, "outside.xml"),
		filepath.Join(staging, "bad;name.xml"),
		filepath.Join(staging, "short~1.xml"),
	} {
		if err := os.WriteFile(path, []byte("<test/>"), 0600); err != nil {
			t.Fatal(err)
		}
		cmd, err := h.appLockerCommand(ctx, alSetLocal, path)
		if filepath.Dir(path) != staging || strings.ContainsAny(filepath.Base(path), ";~") {
			if err == nil || cmd != nil {
				t.Fatal("unsafe path accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Stdin == nil || strings.Contains(strings.Join(cmd.Args, " "), path) || (args != nil && !slices.Equal(args, cmd.Args)) {
			t.Fatal("policy path must be data only")
		}
		args = cmd.Args
		got, err := io.ReadAll(cmd.Stdin)
		if err != nil || string(got) != path {
			t.Fatal("wrong policy path on stdin")
		}
	}
	for _, op := range []alOperation{alReadLocal, alReadEffective} {
		cmd, err := h.appLockerCommand(ctx, op, "")
		if err != nil || cmd.Stdin != nil || slices.Equal(cmd.Args, args) {
			t.Fatalf("invalid read command for %d", op)
		}
		if _, err := h.appLockerCommand(ctx, op, "unexpected.xml"); err == nil {
			t.Fatal("read accepted a policy path")
		}
	}
	if _, err := h.appLockerCommand(ctx, 0, ""); err == nil {
		t.Fatal("unknown operation accepted")
	}
	t.Run("shadowed PowerShell", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "powershell.exe"), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		if cmd, err := h.appLockerCommand(ctx, alReadLocal, ""); err == nil || cmd != nil {
			t.Fatal("accepted a PowerShell executable outside System32")
		}
	})
	mdm, detail, err := h.MDMPolicy()
	if err != nil {
		t.Fatalf("MDM: %v", err)
	}
	gpos, err := h.DomainGPOs()
	if err != nil {
		t.Fatalf("domain GPOs: %v", err)
	}
	local, err := h.LocalPolicy()
	if err != nil {
		t.Fatalf("local policy: %v", err)
	}
	eff, err := h.EffectivePolicy()
	if err != nil {
		t.Fatalf("effective policy: %v", err)
	}
	n.Logf("MDM %v (%s); domain GPOs %v; local %d bytes; effective %d bytes", mdm, detail, gpos, len(local), len(eff))
	dir := filepath.Join("internal", "action", "testdata")
	xml, err := os.ReadFile(filepath.Join(dir, "applocker-minimal.xml"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "applocker-params.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct{ Minimal map[string]any }
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	o := action.Options{AppLocker: h, Services: winServices{}, StateDir: t.TempDir()}
	would, obs, final := action.DecideAppLocker(o, fx.Minimal, false, xml)
	n.Logf("decision: would change %v, observed %v, final %+v", would, obs, final)
	if final != nil && final.Reason == "policy_unreadable" {
		t.Fatalf("the policy Windows wrote did not parse: %s", final.Detail)
	}
}
