//go:build !windows

package remote

// 0.184 (H2): the destination folder is held for the whole upload. These run
// the worker's real receive against the simulator's held folder (an os.Root,
// fs_unix.go). SIMULATION: on Windows the same guarantees come from a handle
// without FILE_SHARE_DELETE, NtCreateFile relative to it with share mode 0
// and a SYSTEM + Administrators DACL, and a rename by handle; the lab runs
// those (lab_dest_windows_test.go).

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A user renames the folder away mid-transfer and puts a link to somewhere
// else in its place (on Windows: a mount point to \RPC Control). Until 0.184
// the file was then moved by path, through the link. Now it is refused, and
// nothing lands anywhere but the folder that was held.
func TestUploadFolderSwappedMidTransferWritesNothingElsewhere(t *testing.T) {
	w, m, root := fileWorker(t)
	m.Up = randBytes(t, 2*FileChunkBytes+5)
	temp := filepath.Join(root, "C", "Temp")
	moved := filepath.Join(root, "C", "Moved")
	target := filepath.Join(root, "C", "Elsewhere")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	// The user's own bytes, waiting at the temporary name the link leads to.
	planted := filepath.Join(target, ".rem0te-"+tid+".part")
	if err := os.WriteFile(planted, []byte("attacker"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.OnPull = func(seq int) {
		if seq == 2 {
			if err := os.Rename(temp, moved); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(target, temp); err != nil {
				t.Error(err)
			}
		}
	}
	_, _, code := w.transfer(context.Background(), up(`C:\Temp\x.bin`, m.Up, false))
	if code != "path_changed" {
		t.Fatalf("code %q, want path_changed", code)
	}
	for _, p := range []string{filepath.Join(target, "x.bin"), filepath.Join(moved, "x.bin")} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
	if b, _ := os.ReadFile(planted); string(b) != "attacker" {
		t.Fatal("the planted file was touched")
	}
	if ents, _ := os.ReadDir(moved); len(ents) != 0 {
		t.Fatalf("the held folder kept %v", ents)
	}
}

// The temporary file is made inside the held folder, exclusively, readable
// by nobody else, and a planted file of the same name is never reused.
func TestUploadTemporaryFileIsExclusiveAndPrivate(t *testing.T) {
	w, m, root := fileWorker(t)
	m.Up = randBytes(t, FileChunkBytes+1)
	part := filepath.Join(root, "C", "Temp", ".rem0te-"+tid+".part")
	m.OnPull = func(seq int) {
		if seq == 1 {
			fi, err := os.Lstat(part)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("temporary file %v %v", fi, err)
			}
		}
	}
	if _, _, code := w.transfer(context.Background(), up(`C:\Temp\y.bin`, m.Up, false)); code != "" {
		t.Fatalf("code %q", code)
	}
	// A file already at the temporary name (planted): refused, untouched.
	if err := os.WriteFile(part, []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.OnPull = nil
	if _, _, code := w.transfer(context.Background(), up(`C:\Temp\z.bin`, m.Up, false)); code != "write_failed" {
		t.Fatalf("code %q", code)
	}
	if b, _ := os.ReadFile(part); string(b) != "planted" {
		t.Fatal("the planted file was reused")
	}
	if _, err := os.Stat(filepath.Join(root, "C", "Temp", "z.bin")); err == nil {
		t.Fatal("placed from a planted temporary file")
	}
}

// The folder must be a folder and not a link when it is opened.
func TestUploadHeldFolderRefusals(t *testing.T) {
	if _, code := openDestDir(filepath.Join(t.TempDir(), "missing")); code != "no_folder" {
		t.Fatalf("missing: %q", code)
	}
	d := t.TempDir()
	if err := os.Symlink(d, d+"-link"); err != nil {
		t.Fatal(err)
	}
	if _, code := openDestDir(d + "-link"); code != "reparse_point" {
		t.Fatalf("link: %q", code)
	}
	h, code := openDestDir(d)
	if code != "" {
		t.Fatal(code)
	}
	defer h.Close()
	if _, err := h.Create("a/b"); err == nil {
		t.Fatal("a name with a separator escaped the held folder")
	}
}
