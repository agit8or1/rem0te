//go:build windows && labwindows

package remote

// The Windows lab for 0.184's held upload folder (H2), on real NTFS, as the
// runner's administrator. It proves the primitives receive() now uses:
//   - the folder, held, cannot be renamed away (no FILE_SHARE_DELETE), which
//     is the first step of swapping it for a mount point to \RPC Control;
//   - the temporary file cannot be opened by anyone else while it is held
//     (share mode 0), and its DACL is SYSTEM and Administrators only,
//     protected — not the folder's;
//   - a rename by handle into the held folder refuses an existing name
//     unless told to replace it, and the placed file then inherits the
//     folder's permissions;
//   - a discarded temporary file is gone;
//   - a junction in the folder's place is refused (reparse_point).
//
// It does not run an object-manager symbolic link attack itself: it proves
// the preconditions that attack needs are refused.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/fsguard"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func TestLabFilesHeldFolder(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "agent/files/held-folder")
	base := `C:\ProgramData\Rem0teLab\held`
	_ = os.RemoveAll(base)
	dir := filepath.Join(base, "dest")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	d, code := openDestDir(dir)
	if code != "" {
		t.Fatalf("open: %s", code)
	}
	if err := os.Rename(dir, dir+"-moved"); err == nil {
		t.Fatal("the held folder was renamed away")
	}
	n.Logf("held folder rename refused")

	f, err := d.Create(".rem0te-lab.part")
	if err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(dir, ".rem0te-lab.part")
	if g, err := os.OpenFile(part, os.O_RDWR, 0); err == nil {
		g.Close()
		t.Fatal("the temporary file was opened by another handle")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := fsguard.FromSD(part, sd)
	if !o.Protected || fsguard.GrantsWrite(o) || len(o.ACEs) != 2 {
		t.Fatalf("temporary file DACL %s", sd.String())
	}
	n.Logf("temporary file unshareable, DACL %s", sd.String())
	if _, err := f.Write([]byte("lab bytes")); err != nil {
		t.Fatal(err)
	}
	if sum, nb, err := handleSHA256(f); err != nil || nb != 9 || sum != hexSHA([]byte("lab bytes")) {
		t.Fatalf("hash by handle %s %d %v", sum, nb, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Place(f, "", "x.txt", false); !errors.Is(err, ErrExists) {
		t.Fatalf("no-replace onto an existing name: %v", err)
	}
	if err := d.Place(f, "", "x.txt", true); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if p, err := d.Placed(f, "x.txt"); err != nil || !samePath(p, filepath.Join(dir, "x.txt")) {
		t.Fatalf("placed at %s %v", p, err)
	}
	if err := d.Release(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(dir, "x.txt")); string(b) != "lab bytes" {
		t.Fatalf("content %q", b)
	}
	if after, err := fsguard.Read(filepath.Join(dir, "x.txt")); err != nil || after.Protected {
		t.Fatalf("placed file did not take the folder's permissions: %+v %v", after, err)
	}
	g, err := d.Create(".rem0te-lab2.part")
	if err != nil {
		t.Fatal(err)
	}
	d.Discard(g, "")
	if _, err := os.Lstat(filepath.Join(dir, ".rem0te-lab2.part")); !os.IsNotExist(err) {
		t.Fatalf("discarded file still there: %v", err)
	}
	d.Close()
	n.Logf("rename by handle: no-replace refused, replace placed, discard removed")

	// A junction in the folder's place.
	other := filepath.Join(base, "other")
	_ = os.MkdirAll(other, 0o755)
	j := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if _, code := openDestDir(j); code != "reparse_point" {
		t.Fatalf("junction: %q", code)
	}
	n.Logf("junction refused")
}
