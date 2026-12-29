//go:build linux

package linuxworker

// linux.rustdesk.reinstall's reach (0.315.1, ra.linux-reinstall; changed in
// 0.315.1 at the owner's decision of 2026-12-28): the signed release's
// posix/rustdesk.txt through the signed update chain (Options.Update.Fetch,
// agent.FetchTarget under the root built into this binary), the package from
// the one fixed location the verified installer uses (RustdeskDownloadBase)
// kept only with its signed SHA-256, and the package library's install
// (Options.RustdeskInstall: linuxhost.Ops.InstallRustdeskDeb). The plan names
// no URL and no path; nothing here takes one from the portal.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// RustdeskDownloadBase is where RustDesk publishes its packages: the same
// location the verified installer fetches from (§207), with the version and
// the file name appended. The bytes are kept only with the signed digest.
const RustdeskDownloadBase = "https://github.com/rustdesk/rustdesk/releases/download/"

// RustdeskReleaseTarget is the signed target naming the version and digests.
const RustdeskReleaseTarget = "posix/rustdesk.txt"

// MaxRustdeskPackage bounds the download.
const MaxRustdeskPackage = 200 << 20

var (
	rdTxtVersionRE = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	rdTxtShaRE     = regexp.MustCompile(`^([0-9a-f]{64})?$`)
)

type rustdeskPkgs struct {
	o       *Options
	apiBase string
}

func (r rustdeskPkgs) dir() string { return filepath.Join(r.o.StateDir, "rustdesk-package") }

func rdArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return ""
}

// ParseRustdeskRelease reads a rem0te-posix-rustdesk/1 file for one
// architecture (x86_64 or aarch64): every line checked, nothing guessed.
func ParseRustdeskRelease(b []byte, arch string) (action.RustdeskRelease, error) {
	if len(b) > 4096 {
		return action.RustdeskRelease{}, errors.New("posix/rustdesk.txt is too long")
	}
	kv := map[string]string{}
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return action.RustdeskRelease{}, errors.New("posix/rustdesk.txt has a line that is not key=value")
		}
		if _, dup := kv[k]; dup {
			return action.RustdeskRelease{}, errors.New("posix/rustdesk.txt names " + k + " twice")
		}
		kv[k] = v
	}
	if kv["schema"] != "rem0te-posix-rustdesk/1" {
		return action.RustdeskRelease{}, errors.New("posix/rustdesk.txt is not a RustDesk digest list this worker reads")
	}
	if !rdTxtVersionRE.MatchString(kv["version"]) {
		return action.RustdeskRelease{}, errors.New("the signed RustDesk version is not x.y.z")
	}
	if arch != "x86_64" && arch != "aarch64" {
		return action.RustdeskRelease{}, errors.New("no RustDesk package is published for this architecture")
	}
	sha, ok := kv["linux_"+arch]
	if !ok || !rdTxtShaRE.MatchString(sha) {
		return action.RustdeskRelease{}, errors.New("the signed release has no well-formed digest for linux " + arch)
	}
	return action.RustdeskRelease{Version: kv["version"], Arch: arch, SHA256: sha}, nil
}

func (r rustdeskPkgs) SignedRustdeskRelease() (action.RustdeskRelease, error) {
	if r.o.Update == nil || r.o.Update.Fetch == nil {
		return action.RustdeskRelease{}, errors.New("this worker has no signed update chain here")
	}
	if err := os.MkdirAll(r.dir(), 0o700); err != nil {
		return action.RustdeskRelease{}, err
	}
	staged := filepath.Join(r.dir(), "rustdesk.txt.verified")
	_ = os.Remove(staged)
	defer os.Remove(staged)
	sha, pause, err := r.o.Update.Fetch(r.apiBase, RustdeskReleaseTarget, staged)
	if err != nil {
		return action.RustdeskRelease{}, fmt.Errorf("fetching the signed %s: %w", RustdeskReleaseTarget, err)
	}
	if pause.UpdatesPaused() || sha == "" {
		return action.RustdeskRelease{}, action.ErrUpdatesPaused
	}
	b, err := os.ReadFile(staged)
	if err != nil {
		return action.RustdeskRelease{}, err
	}
	if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sha {
		return action.RustdeskRelease{}, errors.New("the staged posix/rustdesk.txt does not match its signed digest")
	}
	return ParseRustdeskRelease(b, rdArch(r.o.Arch))
}

// rustdeskPackageURL is the one location a version's package is fetched
// from: the base, the version, rustdesk-<version>-<arch>.deb. Both are
// checked shapes, never text from the portal.
func rustdeskPackageURL(base string, rel action.RustdeskRelease) (string, error) {
	if !rdTxtVersionRE.MatchString(rel.Version) || (rel.Arch != "x86_64" && rel.Arch != "aarch64") {
		return "", errors.New("not a RustDesk release this worker fetches")
	}
	return base + rel.Version + "/rustdesk-" + rel.Version + "-" + rel.Arch + ".deb", nil
}

func (r rustdeskPkgs) FetchRustdeskPackage(rel action.RustdeskRelease) (string, error) {
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(rel.SHA256) {
		return "", errors.New("no signed digest")
	}
	base := RustdeskDownloadBase
	if r.o.RustdeskDownloadBase != "" {
		base = r.o.RustdeskDownloadBase
	}
	u, err := rustdeskPackageURL(base, rel)
	if err != nil {
		return "", err
	}
	scheme := "https"
	if pu, err := url.Parse(base); err == nil && pu.Scheme == "http" && (pu.Hostname() == "127.0.0.1" || pu.Hostname() == "localhost") {
		scheme = "http" // the simulator's loopback stand-in only
	}
	hc := &http.Client{Timeout: 15 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// RustDesk's release download redirects to its storage: followed only over the same scheme, at most five times.
		if len(via) >= 5 || req.URL.Scheme != scheme {
			return errors.New("redirect refused")
		}
		return nil
	}}
	resp, err := hc.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(r.dir(), 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(r.dir(), "rustdesk-"+rel.Version+"-"+rel.Arch+".deb")
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, MaxRustdeskPackage+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n > MaxRustdeskPackage {
		_ = os.Remove(dst)
		if err == nil {
			err = errors.New("the package is larger than the worker accepts")
		}
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != rel.SHA256 {
		_ = os.Remove(dst)
		return "", fmt.Errorf("digest_mismatch: the package's SHA-256 is %s, the signed release says %s", got, rel.SHA256)
	}
	return dst, nil
}

func (r rustdeskPkgs) InstallRustdeskPackage(path, version string) (string, error) {
	if r.o.RustdeskInstall == nil {
		return "", errors.New("this worker cannot install packages here")
	}
	if filepath.Dir(path) != r.dir() {
		return "", errors.New("not the package this worker downloaded")
	}
	return r.o.RustdeskInstall(path, version)
}

// rustdeskPackages is linux.rustdesk.reinstall's reach for this poll; nil
// where the worker cannot fetch signed targets or install.
func (o *Options) rustdeskPackages(apiBase string) action.LinuxRustdeskPackages {
	if o.Update == nil || o.Update.Fetch == nil || o.RustdeskInstall == nil {
		return nil
	}
	return rustdeskPkgs{o: o, apiBase: apiBase}
}
