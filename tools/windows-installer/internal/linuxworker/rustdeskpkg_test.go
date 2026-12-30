//go:build linux

package linuxworker

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// linux.rustdesk.reinstall's reach (0.315.1, ra.linux-reinstall): the signed
// posix/rustdesk.txt read strictly, and the package kept only with its
// signed digest, fetched from the one fixed location (a loopback stand-in
// here).

func TestParseRustdeskRelease(t *testing.T) {
	x, a := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	good := "schema=rem0te-posix-rustdesk/1\nversion=1.4.9\nlinux_x86_64=" + x + "\nlinux_aarch64=" + a + "\nmacos_x86_64=\nmacos_aarch64=\n"
	r, err := ParseRustdeskRelease([]byte(good), "x86_64")
	if err != nil || r.Version != "1.4.9" || r.SHA256 != x || r.Arch != "x86_64" {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := ParseRustdeskRelease([]byte(good), "aarch64"); err != nil || r.SHA256 != a {
		t.Fatalf("%+v %v", r, err)
	}
	for name, b := range map[string]string{
		"another schema":   strings.Replace(good, "rem0te-posix-rustdesk/1", "rem0te-posix-rustdesk/2", 1),
		"a bad version":    strings.Replace(good, "version=1.4.9", "version=1.4.9;id", 1),
		"a short digest":   strings.Replace(good, x, "abc", 1),
		"a key twice":      good + "version=1.4.8\n",
		"a line without =": good + "junk\n",
		"no arch line":     strings.Replace(good, "linux_x86_64="+x+"\n", "", 1),
	} {
		if _, err := ParseRustdeskRelease([]byte(b), "x86_64"); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	if _, err := ParseRustdeskRelease([]byte(good), "riscv64"); err == nil {
		t.Fatal("accepted an architecture with no package")
	}
}

func TestFetchRustdeskPackageKeepsOnlyTheSignedDigest(t *testing.T) {
	body := []byte("!<arch>\nstand-in rustdesk 1.4.9 package\n")
	sum := sha256.Sum256(body)
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/1.4.9/rustdesk-1.4.9-x86_64.deb" {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	state := t.TempDir()
	o := &Options{StateDir: state, RustdeskDownloadBase: srv.URL + "/", RustdeskInstall: func(p, v string) (string, error) { return v, nil }}
	pk := rustdeskPkgs{o: o}
	rel := action.RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: hex.EncodeToString(sum[:])}
	p, err := pk.FetchRustdeskPackage(rel)
	if err != nil || filepath.Dir(p) != filepath.Join(state, "rustdesk-package") || strings.Join(paths, ",") != "/1.4.9/rustdesk-1.4.9-x86_64.deb" {
		t.Fatalf("%q %v %v", p, err, paths)
	}
	if b, _ := os.ReadFile(p); string(b) != string(body) {
		t.Fatal("not the bytes served")
	}
	if v, err := pk.InstallRustdeskPackage(p, "1.4.9"); err != nil || v != "1.4.9" {
		t.Fatalf("install %q %v", v, err)
	}
	if _, err := pk.InstallRustdeskPackage("/tmp/rustdesk-1.4.9-x86_64.deb", "1.4.9"); err == nil {
		t.Fatal("installed a file the worker did not download")
	}
	rel.SHA256 = strings.Repeat("00", 32)
	if p2, err := pk.FetchRustdeskPackage(rel); err == nil || !strings.Contains(err.Error(), "digest_mismatch") || p2 != "" {
		t.Fatalf("a digest that misses: %q %v", p2, err)
	}
	if _, err := os.Stat(filepath.Join(state, "rustdesk-package", "rustdesk-1.4.9-x86_64.deb")); !os.IsNotExist(err) {
		t.Fatal("a package that misses its digest stays on disk")
	}
	if _, err := pk.FetchRustdeskPackage(action.RustdeskRelease{Version: "1.4.9; reboot", Arch: "x86_64", SHA256: hex.EncodeToString(sum[:])}); err == nil {
		t.Fatal("fetched a version outside the shape")
	}
	if u, _ := rustdeskPackageURL(RustdeskDownloadBase, action.RustdeskRelease{Version: "1.4.9", Arch: "aarch64"}); u != "https://github.com/rustdesk/rustdesk/releases/download/1.4.9/rustdesk-1.4.9-aarch64.deb" {
		t.Fatalf("the fixed location: %s", u)
	}
	if (&Options{}).rustdeskPackages("https://portal.example.com/api/v1") != nil {
		t.Fatal("offered without a signed chain and an install")
	}
}
