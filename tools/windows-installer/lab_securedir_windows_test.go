//go:build windows && labwindows

package main

// The Windows lab for 0.184's SecureDir (H1) and the uninstaller guard (L2),
// on real NTFS, as the runner's administrator. A "standard user's" folder is
// made by giving it the Users group as owner (SeRestorePrivilege lets the
// administrator name any owner), with Users granted full control, which is
// what a user who created C:\ProgramData\Rem0te before the first install
// holds.

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/fsguard"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

const labUsersSID = "S-1-5-32-545"

// asUsers makes p look created by a standard user: owner Users, Users full
// control (inheritable on a folder).
func asUsers(t *testing.T, p string, dir bool) {
	t.Helper()
	enableOwnerPrivileges()
	sddl := "O:" + labUsersSID + "D:P(A;;FA;;;" + labUsersSID + ")(A;;FA;;;SY)(A;;FA;;;BA)"
	if dir {
		sddl = "O:" + labUsersSID + "D:P(A;OICI;FA;;;" + labUsersSID + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
		t.Fatalf("making %s a user's: %v", p, err)
	}
}

func TestLabSecureDir(t *testing.T) {
	labevidence.Require(t)
	base := `C:\ProgramData\Rem0teLab\securedir`
	_ = os.RemoveAll(base)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	w := &winPlatform{}
	step := func(name string, f func(t *testing.T, n *labevidence.Note)) {
		t.Run(name, func(t *testing.T) { f(t, labevidence.Track(t, "agent/securedir/"+name)) })
	}

	step("user-created-directory-is-taken-and-emptied", func(t *testing.T, n *labevidence.Note) {
		dir := filepath.Join(base, "planted")
		_ = os.MkdirAll(filepath.Join(dir, "tuf", "metadata"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "tuf", "metadata", "root.json"), []byte(`{"planted":true}`), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "agent-pin.json"), []byte(`{"portal":"evil.example"}`), 0o644)
		// A junction to a folder outside, holding a file that must survive.
		outside := filepath.Join(base, "outside")
		_ = os.MkdirAll(outside, 0o755)
		_ = os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("keep"), 0o644)
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "link"), outside).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
		before, _ := fsguard.Read(outside)
		asUsers(t, filepath.Join(dir, "agent-pin.json"), false)
		asUsers(t, filepath.Join(dir, "tuf"), true)
		asUsers(t, dir, true)
		if err := w.SecureDir(dir); err != nil {
			t.Fatal(err)
		}
		o, err := fsguard.Read(dir)
		if err != nil || !fsguard.Locked(o) || o.Owner != fsguard.SIDAdministrators {
			t.Fatalf("not locked: %+v %v", o, err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Fatalf("kept from a user's directory: %v", ents)
		}
		if b, _ := os.ReadFile(filepath.Join(outside, "keep.txt")); string(b) != "keep" {
			t.Fatal("the junction's target was touched")
		}
		if after, _ := fsguard.Read(outside); after.Owner != before.Owner || len(after.ACEs) != len(before.ACEs) {
			t.Fatal("the junction's target's permissions changed")
		}
		n.Logf("owner Administrators, DACL locked, contents removed, junction target untouched")
	})

	step("admin-directory-keeps-its-files-and-loses-planted-ones", func(t *testing.T, n *labevidence.Note) {
		dir := filepath.Join(base, "mixed")
		_ = os.MkdirAll(dir, 0o755) // inherits ProgramData's Users create rights
		_ = os.WriteFile(filepath.Join(dir, "heartbeat.dat"), []byte(`{"agentSecret":"x"}`), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "wua-planted.ps1"), []byte("evil"), 0o644)
		asUsers(t, filepath.Join(dir, "wua-planted.ps1"), false)
		if err := w.SecureDir(dir); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "heartbeat.dat")); err != nil || string(b) != `{"agentSecret":"x"}` {
			t.Fatalf("the administrator's file was lost: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "wua-planted.ps1")); !os.IsNotExist(err) {
			t.Fatal("the planted file is still there")
		}
		hb, _ := fsguard.Read(filepath.Join(dir, "heartbeat.dat"))
		if fsguard.GrantsWrite(hb) {
			t.Fatalf("a kept file still grants write: %+v", hb)
		}
		n.Logf("heartbeat.dat kept and re-locked; planted script removed")
	})

	step("new-directory-is-created-locked", func(t *testing.T, n *labevidence.Note) {
		dir := filepath.Join(base, "new", "child")
		if err := w.SecureDir(dir); err != nil {
			t.Fatal(err)
		}
		if o, err := fsguard.Read(dir); err != nil || !fsguard.Locked(o) {
			t.Fatalf("%+v %v", o, err)
		}
		// Already the agent's: left alone (a second call changes nothing).
		if err := w.SecureDir(dir); err != nil {
			t.Fatal(err)
		}
		n.Logf("created with the protected SYSTEM + Administrators DACL")
	})

	step("reparse-point-refused", func(t *testing.T, n *labevidence.Note) {
		target := filepath.Join(base, "jt")
		_ = os.MkdirAll(target, 0o755)
		j := filepath.Join(base, "jdir")
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
		if err := w.SecureDir(j); err == nil {
			t.Fatal("a junction was used as a state directory")
		}
		n.Logf("junction refused")
	})
}

func TestLabUninstallerGuard(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "agent/program-remove/uninstaller-guard")
	// The lab's own uninstaller copies live in a locked folder.
	exe := labCopy(t, "labuninst.exe")
	if why := (winPrograms{}).Exposure(exe); why != "" {
		t.Fatalf("a locked folder's uninstaller is exposed: %s", why)
	}
	// C:\lab-open inherits the drive root's Authenticated Users Modify:
	// exactly a per-machine program installed outside Program Files.
	open := `C:\lab-open`
	_ = os.MkdirAll(open, 0o755)
	dst := filepath.Join(open, "unins000.exe")
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
	why := (winPrograms{}).Exposure(dst)
	if why == "" {
		t.Fatal("an uninstaller in a folder every user may write to was not exposed")
	}
	n.Logf("C:\\lab-bin (locked): protected; C:\\lab-open: %s", why)
}
