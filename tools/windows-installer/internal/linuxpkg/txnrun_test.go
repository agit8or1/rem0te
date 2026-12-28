package linuxpkg

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The worker's transaction steps (0.259, §261) over the fixture runner:
// testdata/debian12/worker and its scenarios, transcribed by hand from APT
// and dpkg's output formats (not recorded; testdata/README.md).

const (
	tEP = "cm0endpoint00000001"
	tID = "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
)

func txnEnv(t *testing.T, name string) (TxnEnv, *memSys, *fakeRunner) {
	t.Helper()
	sys, run := loadScenario(t, name)
	det := Detect(context.Background(), sys, run)
	e := Env{Sys: sys, Run: run, Det: det, Now: fixedNow}
	a, err := NewAdapter(e)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	run.ran = nil // detection's reads
	return TxnEnv{Env: e, A: a, EndpointID: tEP, Identity: tID, Sleep: func(time.Duration) {}}, sys, run
}

var opensslWant = []PkgWant{{Name: "openssl", Arch: "amd64", Version: "3.0.15-1~deb12u1"}}

// approvedManifest is what a person approved: the preview of openssl on the
// unchanged machine.
func approvedManifest(t *testing.T, downloadOnly bool) Manifest {
	t.Helper()
	tx, _, run := txnEnv(t, "debian12/worker")
	p := tx.Preview(context.Background(), opensslWant, downloadOnly)
	noMisses(t, run)
	if p.Outcome != "succeeded" || p.Manifest == nil {
		t.Fatalf("preview: %+v", p)
	}
	return *p.Manifest
}

// changed reports whether the package manager was asked to change packages.
func changed(run *fakeRunner) []string {
	var out []string
	for _, c := range run.ran {
		if c.Install {
			out = append(out, strings.Join(c.Argv(), " "))
		}
	}
	return out
}

func TestPreviewReturnsTheExactManifest(t *testing.T) {
	m := approvedManifest(t, false)
	if err := m.Verify(); err != nil {
		t.Fatal(err)
	}
	if m.EndpointID != tEP || m.Identity != tID || m.PM != PMApt || m.OS.ID != "debian" || m.Kernel || m.DownloadOnly || len(m.Removals) != 0 {
		t.Fatalf("manifest: %+v", m)
	}
	// The dependency the package manager pulls in (libssl3) is in the manifest, pinned.
	if len(m.Ops) != 2 || m.Ops[0].Name != "libssl3" || m.Ops[0].To != "3.0.15-1~deb12u1" || *m.Ops[0].From != "3.0.14-1~deb12u2" || m.Ops[1].Name != "openssl" {
		t.Fatalf("ops: %+v", m.Ops)
	}
	h, _ := m.Hash()
	if h != m.ManifestSha256 || len(h) != 64 {
		t.Fatalf("hash %s / %s", h, m.ManifestSha256)
	}
}

func TestPreviewRefusesAVersionTheInventoryDidNotShow(t *testing.T) {
	tx, _, run := txnEnv(t, "debian12/worker")
	p := tx.Preview(context.Background(), []PkgWant{{Name: "openssl", Arch: "amd64", Version: "3.0.15-1~deb12u1"}, {Name: "nginx", Arch: "amd64", Version: "1.22.1-9+deb12u1"}}, false)
	if p.Outcome != "failed" || (p.Reason != ErrPackageHeld) {
		// nginx is held in the base fixture (apt-mark showhold).
		t.Fatalf("a held package is never previewed: %+v", p)
	}
	if len(changed(run)) != 0 {
		t.Fatal("a preview changed something")
	}
}

func TestInstallSucceedsOnlyOnThePackageDatabase(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker")
	r := tx.Execute(context.Background(), m, nil)
	noMisses(t, run)
	if r.Outcome != "succeeded" || r.Verified == nil || !*r.Verified || r.Recovery != nil {
		t.Fatalf("install: %+v", r)
	}
	if len(r.Packages) != 2 || !*r.Packages[0].OK || *r.Packages[1].Installed != "3.0.15-1~deb12u1" {
		t.Fatalf("packages: %+v", r.Packages)
	}
	if *r.Before[1].Version != "3.0.14-1~deb12u2" || *r.After[1].Version != "3.0.15-1~deb12u1" {
		t.Fatalf("before/after: %+v %+v", r.Before, r.After)
	}
	ch := changed(run)
	if len(ch) != 1 || ch[0] != "/usr/bin/apt-get -y -q --no-remove -o Dpkg::Options::=--force-confold install --only-upgrade libssl3:amd64=3.0.15-1~deb12u1 openssl:amd64=3.0.15-1~deb12u1" {
		t.Fatalf("ran: %v", ch)
	}
	if r.Bandwidth == nil || r.Bandwidth.Applied {
		t.Fatalf("no limit was asked for: %+v", r.Bandwidth)
	}
}

func TestInstallAppliesTheBandwidthLimitWhereAPTHasOne(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker")
	kb := 500
	r := tx.Execute(context.Background(), m, &kb)
	if r.Outcome != "succeeded" || r.Bandwidth == nil || !r.Bandwidth.Applied {
		t.Fatalf("install: %+v", r)
	}
	if ch := changed(run); len(ch) != 1 || !strings.HasPrefix(ch[0], "/usr/bin/apt-get -o Acquire::http::Dl-Limit=500 -o Acquire::https::Dl-Limit=500 -y -q --no-remove") {
		t.Fatalf("ran: %v", ch)
	}
}

func TestBandwidthIsSaidWhereThePackageManagerHasNone(t *testing.T) {
	c, err := buildCmd(ToolZypper, "/usr/bin/zypper", []string{"--non-interactive", "install", "curl"})
	if err != nil {
		t.Fatal(err)
	}
	kb := 100
	out, bi := WithBandwidth(PMZypper, c, &kb)
	if bi.Applied || !strings.Contains(bi.Note, "not supported by this package manager") || strings.Join(out.Args, " ") != "--non-interactive install curl" {
		t.Fatalf("%+v %+v", out, bi)
	}
	out, bi = WithBandwidth(PMDnf5, Cmd{Tool: ToolDnf5, Path: "/usr/bin/dnf5", Args: []string{"-y", "upgrade"}}, &kb)
	if !bi.Applied || out.Args[0] != "--setopt=throttle=100k" {
		t.Fatalf("%+v %+v", out, bi)
	}
	big := MaxBandwidthKBps + 1
	if out, _ := WithBandwidth(PMApt, c, &big); out.Path != "" {
		t.Fatal("an out-of-range limit was applied")
	}
}

func TestTransactionChangedRunsNothing(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker/changed")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "refused" || r.Reason != ErrTransactionChange || len(r.Changes) == 0 || !strings.Contains(strings.Join(r.Changes, ";"), "libssl3") {
		t.Fatalf("a moved version: %+v", r)
	}
	if r.ManifestSha256 != m.ManifestSha256 || r.Manifest == nil || r.Manifest.ManifestSha256 == m.ManifestSha256 {
		t.Fatalf("the refusal names the approved hash and returns the fresh manifest: %+v", r)
	}
	if len(changed(run)) != 0 {
		t.Fatalf("ran: %v", changed(run))
	}
}

func TestADependencyAddedAfterApprovalIsAChangedTransaction(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker/dep-added")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "refused" || r.Reason != ErrTransactionChange || !strings.Contains(strings.Join(r.Changes, ";"), "op added: install openssl-provider-legacy") {
		t.Fatalf("a new dependency: %+v", r)
	}
	if len(changed(run)) != 0 {
		t.Fatalf("ran: %v", changed(run))
	}
}

func TestAHeldPackageIsRespected(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker/held")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "refused" || r.Reason != ErrPackageHeld || !strings.Contains(r.Detail, "openssl") || len(changed(run)) != 0 {
		t.Fatalf("held: %+v", r)
	}
}

func TestInsufficientDiskIsRefusedBeforeAnythingRuns(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/low-disk")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "refused" || r.Reason != ErrInsufficientDisk || len(r.Preflight) == 0 || len(changed(run)) != 0 {
		t.Fatalf("low disk: %+v", r)
	}
	for _, c := range run.ran {
		if c.Tool == ToolAptGet && len(c.Args) > 0 && c.Args[0] == "-s" && strings.Contains(strings.Join(c.Args, " "), "install") {
			t.Fatalf("re-simulated after a failed preflight: %v", c.Argv())
		}
	}
}

func TestALockIsWaitedForThenRefusedNeverBroken(t *testing.T) {
	m := approvedManifest(t, false)
	tx, sys, run := txnEnv(t, "debian12/worker/locked")
	locks := string(sys.files["/proc/locks"])
	var slept time.Duration
	tx.LockWait, tx.LockPoll = time.Minute, 15*time.Second
	tx.Sleep = func(d time.Duration) { slept += d }
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "refused" || r.Reason != ErrPMLocked || slept != time.Minute || r.LockWaited != time.Minute || !strings.Contains(r.Detail, "31337") {
		t.Fatalf("locked: slept %s, %+v", slept, r)
	}
	if string(sys.files["/proc/locks"]) != locks || sys.files["/var/lib/dpkg/lock-frontend"] == nil && sys.tools["/var/lib/dpkg/lock-frontend"] {
		t.Fatal("the lock was touched")
	}
	if len(run.ran) != 0 {
		t.Fatalf("something ran while the lock was held: %v", run.ran[0].Argv())
	}
}

func TestALockReleasedWhileWaitingLetsTheInstallGoAhead(t *testing.T) {
	m := approvedManifest(t, false)
	tx, sys, run := txnEnv(t, "debian12/worker/locked")
	polls := 0
	tx.LockWait, tx.LockPoll = time.Minute, 15*time.Second
	tx.Sleep = func(time.Duration) {
		polls++
		if polls == 2 {
			// The other package manager finished: its lock is gone.
			sys.addFile("/proc/locks", []byte("2: POSIX  ADVISORY  WRITE 812 08:01:999 0 EOF\n"))
		}
	}
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "succeeded" || r.LockWaited != 30*time.Second {
		t.Fatalf("waited %s: %+v", r.LockWaited, r)
	}
	if len(changed(run)) != 1 {
		t.Fatalf("ran: %v", changed(run))
	}
}

func TestVerificationFailsWhenTheDatabaseShowsAnotherVersion(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, _ := txnEnv(t, "debian12/worker/verify-wrong")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "failed" || r.Reason != ErrVerificationFailed || r.Verified == nil || *r.Verified || r.Recovery == nil || r.Recovery.Procedure != "docs/linux-updates.md#recovery-apt" {
		t.Fatalf("exit 0 is not success: %+v", r)
	}
	if *r.Packages[1].OK || *r.Packages[1].Installed != "3.0.14-1~deb12u2" {
		t.Fatalf("openssl: %+v", r.Packages[1])
	}
	// The verify action reads the same database.
	tx2, _, _ := txnEnv(t, "debian12/worker/verify-wrong")
	tx2.Env.Run.(*fakeRunner).calls[strings.Join([]string{"/usr/bin/dpkg-query", "-W", "--showformat=${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\t${Essential}\\t${Priority}\\n"}, " ")] = 2
	v := tx2.Verify(context.Background(), []PkgWant{{Name: "openssl", Arch: "amd64", Version: "3.0.15-1~deb12u1"}, {Name: "libssl3", Arch: "amd64", Version: "3.0.15-1~deb12u1"}})
	if v.Outcome != "failed" || v.Reason != ErrVerificationFailed || *v.Packages[0].OK || !*v.Packages[1].OK {
		t.Fatalf("verify: %+v", v)
	}
}

func TestAFailedPackageManagerIsFailedWithItsRecovery(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, _ := txnEnv(t, "debian12/worker/pm-fails")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "failed" || r.Reason != ErrPMFailed || r.Recovery == nil || r.Recovery.State != "failed" || r.Verified == nil || *r.Verified {
		t.Fatalf("pm fails: %+v", r)
	}
	if !strings.Contains(r.Detail, "exited 100") || !strings.Contains(r.Detail, "1 of 2") {
		t.Fatalf("detail: %s", r.Detail)
	}
}

func TestAnInterruptedInstallIsUncertainWithItsProcedure(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker/verify-wrong")
	r := tx.Interrupted(context.Background(), &m)
	if r.Outcome != "uncertain" || r.Reason != "interrupted" || r.Recovery == nil || r.Recovery.State != "interrupted" || r.Recovery.Procedure != "docs/linux-updates.md#recovery-apt" {
		t.Fatalf("interrupted: %+v", r)
	}
	if !strings.Contains(r.Detail, "does not run it again") || len(changed(run)) != 0 {
		t.Fatalf("interrupted ran something or promised a repair: %+v", r)
	}
	for _, c := range run.ran {
		if c.Tool == ToolDpkg && strings.Contains(strings.Join(c.Args, " "), "--configure") {
			t.Fatal("dpkg --configure -a was run")
		}
	}
}

func TestDownloadOnlyStagesAndInstallsNothing(t *testing.T) {
	m := approvedManifest(t, true)
	if !m.DownloadOnly {
		t.Fatal("download-only manifest")
	}
	tx, sys, run := txnEnv(t, "debian12/worker")
	// 0.300 (pm.linux-download-cache-verify): what apt writes.
	sys.addDir("/var/cache/apt/archives")
	for _, o := range m.Ops {
		sys.addFile("/var/cache/apt/archives/"+CachedFileName(PMApt, o), []byte("!<arch>\n"))
	}
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "succeeded" || r.Verified == nil || !*r.Verified || r.VerifiedBy != "package-cache" || !strings.Contains(r.Detail, "nothing was installed") || len(r.Packages) != len(m.Ops) {
		t.Fatalf("download: %+v", r)
	}
	if ch := changed(run); len(ch) != 1 || !strings.Contains(ch[0], "--download-only") {
		t.Fatalf("ran: %v", ch)
	}
	// An install manifest is not a download one, nor the reverse.
	inst := approvedManifest(t, false)
	if same, _ := SameTransaction(m, inst); same {
		t.Fatal("download-only and install manifests compare equal")
	}
}

func TestAManifestForAnotherComputerOrTamperedIsRefused(t *testing.T) {
	m := approvedManifest(t, false)
	tx, _, run := txnEnv(t, "debian12/worker")
	other := m
	other.EndpointID = "cm0endpoint00000002"
	other.ManifestSha256, _ = other.Hash()
	if r := tx.Execute(context.Background(), other, nil); r.Reason != ErrManifestWrongDevice {
		t.Fatalf("other computer: %+v", r)
	}
	tampered := m
	tampered.Ops = append([]TxnOp(nil), m.Ops...)
	tampered.Ops[1].To = "3.0.16-1"
	if r := tx.Execute(context.Background(), tampered, nil); r.Reason != ErrManifestInvalid {
		t.Fatalf("tampered: %+v", r)
	}
	if len(run.ran) != 0 {
		t.Fatalf("ran: %v", run.ran[0].Argv())
	}
}

func TestARepositoryFailureIsNeverClean(t *testing.T) {
	tx, _, _ := txnEnv(t, "debian12/refresh-failure")
	r := tx.Refresh(context.Background())
	if r.Outcome != "failed" || r.Reason != ErrRefreshFailed || r.Refresh == nil || r.Refresh.OK == nil || *r.Refresh.OK {
		t.Fatalf("refresh: %+v", r)
	}
	got := map[string]*bool{}
	for _, x := range r.Refresh.Repos {
		got[x.Repo] = x.OK
	}
	if ok := got["http://deb.debian.org/debian bookworm"]; ok == nil || !*ok {
		t.Fatalf("the repository that was read: %+v", r.Refresh.Repos)
	}
	for _, failed := range []string{"http://deb.debian.org/debian-security bookworm-security", "https://download.docker.com/linux/debian bookworm"} {
		if ok := got[failed]; ok == nil || *ok {
			t.Fatalf("%s: %+v", failed, r.Refresh.Repos)
		}
	}
	if _, ok := got[Unattributed]; ok {
		t.Fatalf("the summary line was counted as another failure: %+v %v", r.Refresh.Repos, *r.Refresh.Repos[0].Error)
	}
	if r.Refresh.Repos[0].OK == nil || *r.Refresh.Repos[0].OK {
		t.Fatal("failures are listed first")
	}
	// A clean refresh.
	tx2, _, _ := txnEnv(t, "debian12")
	if c := tx2.Refresh(context.Background()); c.Outcome != "succeeded" {
		t.Fatalf("clean refresh: %+v", c)
	}
	// A failure with no line names an unattributed failure, never clean.
	no := RefreshByRepo(PMDnf5, RefreshInfo{OK: ptr(false)}, []TxnRepo{{ID: "fedora"}})
	if len(no) != 2 || no[0].Repo != Unattributed || *no[0].OK || no[1].OK != nil {
		t.Fatalf("%+v", no)
	}
	dn := RefreshByRepo(PMDnf4, RefreshInfo{OK: ptr(false), Errors: []string{"Error: Failed to download metadata for repo 'epel': Cannot download repomd.xml"}}, []TxnRepo{{ID: "baseos"}, {ID: "epel"}})
	if dn[0].Repo != "epel" || *dn[0].OK || dn[1].Repo != "baseos" || dn[1].OK != nil {
		t.Fatalf("%+v", dn)
	}
}

func TestSecurityOnlyFilteringNamesOnlyKnownSecurityUpdates(t *testing.T) {
	st, _ := scanScenario(t, "debian12", false)
	sec, unknown := SecurityOnly(st.Updates)
	var names []string
	for _, u := range sec {
		names = append(names, u.Name)
		if u.Security == nil || !*u.Security {
			t.Fatalf("%s is not a known security update", u.Name)
		}
	}
	// docker-ce-cli comes from a vendor repository: unknown, left out and counted, never treated as "not security".
	if strings.Contains(strings.Join(names, ","), "docker-ce-cli") || strings.Contains(strings.Join(names, ","), "tzdata") || unknown < 1 {
		t.Fatalf("security only: %v (unknown %d)", names, unknown)
	}
	if !strings.Contains(strings.Join(names, ","), "libc6") {
		t.Fatalf("security only: %v", names)
	}
}

func TestTheWorkerScenarioScansWhatItInstalls(t *testing.T) {
	st, run := scanScenario(t, "debian12/worker", false)
	noMisses(t, run)
	o, l, n := findUpdate(st.Updates, "openssl"), findUpdate(st.Updates, "libssl3"), findUpdate(st.Updates, "nginx")
	if o == nil || l == nil || n == nil || o.Security == nil || !*o.Security || o.Candidate != "3.0.15-1~deb12u1" || *o.Installed != "3.0.14-1~deb12u2" || o.SizeBytes == nil || !n.Held {
		t.Fatalf("updates: %+v", st.Updates)
	}
	m := approvedManifest(t, false)
	tx, _, _ := txnEnv(t, "debian12/worker")
	if r := tx.Execute(context.Background(), m, nil); r.DownloadBytes == nil || *r.DownloadBytes != 2027412+1186980 {
		t.Fatalf("download size: %+v", r.DownloadBytes)
	}
}

// 0.300 (pm.linux-download-cache-verify): a download whose files are not in
// the cache is failed, never succeeded on the exit code; an empty file or a
// link is not a package; an unreadable cache is said, not assumed.
func TestDownloadOnlyChecksTheCacheFileByFile(t *testing.T) {
	m := approvedManifest(t, true)
	tx, sys, _ := txnEnv(t, "debian12/worker")
	sys.addDir("/var/cache/apt/archives")
	r := tx.Execute(context.Background(), m, nil)
	if r.Outcome != "failed" || r.Reason != ErrVerificationFailed || r.Verified == nil || *r.Verified || !strings.Contains(r.Detail, "not in the package manager's cache (libssl3, openssl)") {
		t.Fatalf("missing file: %+v", r)
	}
	tx, sys, _ = txnEnv(t, "debian12/worker")
	for _, o := range m.Ops {
		sys.addFile("/var/cache/apt/archives/"+CachedFileName(PMApt, o), nil)
	}
	if r := tx.Execute(context.Background(), m, nil); r.Outcome != "failed" || r.Verified == nil || *r.Verified {
		t.Fatalf("an empty file is not a package: %+v", r)
	}
	tx, _, _ = txnEnv(t, "debian12/worker")
	if r := tx.Execute(context.Background(), m, nil); r.Outcome != "succeeded" || r.Verified != nil || !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("no cache directory: %+v", r)
	}
}

func TestCachedFileNames(t *testing.T) {
	cases := []struct {
		pm   PMKind
		op   TxnOp
		want string
	}{
		{PMApt, TxnOp{Name: "openssl", Arch: "amd64", To: "3.0.15-1~deb12u1"}, "openssl_3.0.15-1~deb12u1_amd64.deb"},
		{PMApt, TxnOp{Name: "tzdata", Arch: "all", To: "1:2024b-0+deb12u1"}, "tzdata_1%3a2024b-0+deb12u1_all.deb"},
		{PMDnf4, TxnOp{Name: "openssl-libs", Arch: "x86_64", To: "1:3.2.2-6.el9_5"}, "openssl-libs-3.2.2-6.el9_5.x86_64.rpm"},
		{PMZypper, TxnOp{Name: "vim", Arch: "x86_64", To: "9.1.0836-1.1"}, "vim-9.1.0836-1.1.x86_64.rpm"},
		{PMApk, TxnOp{Name: "musl", Arch: "x86_64", To: "1.2.5-r0"}, ""},
		{PMApt, TxnOp{Name: "../x", Arch: "amd64", To: "1"}, ""},
	}
	for _, c := range cases {
		if got := CachedFileName(c.pm, c.op); got != c.want {
			t.Errorf("%s %+v: %q, want %q", c.pm, c.op, got, c.want)
		}
	}
}

func TestTheRPMCacheIsFoundUnderItsRepositoryDirectory(t *testing.T) {
	sys := newMemSys()
	op := TxnOp{Name: "openssl-libs", Arch: "x86_64", To: "1:3.2.2-6.el9_5"}
	sys.addFile("/var/cache/dnf/baseos-0123456789abcdef/packages/openssl-libs-3.2.2-6.el9_5.x86_64.rpm", []byte("rpm"))
	if _, v, _ := VerifyCache(sys, PMDnf4, []TxnOp{op}); v == nil || !*v {
		t.Fatalf("dnf 4: %v", v)
	}
	sys2 := newMemSys()
	sys2.addFile("/var/cache/zypp/packages/repo-oss/x86_64/vim-9.1.0836-1.1.x86_64.rpm", []byte("rpm"))
	if _, v, _ := VerifyCache(sys2, PMZypper, []TxnOp{{Name: "vim", Arch: "x86_64", To: "9.1.0836-1.1"}}); v == nil || !*v {
		t.Fatalf("zypper: %v", v)
	}
	if _, v, missing := VerifyCache(sys2, PMZypper, []TxnOp{{Name: "vim", Arch: "x86_64", To: "9.1.0837-1.1"}}); v == nil || *v || len(missing) != 1 {
		t.Fatalf("another version is not the approved file: %v %v", v, missing)
	}
}

// 0.306 (pm.linux-download-cache-custom-dir): a cache moved by configuration
// is read where it was moved, and the default directory is no longer trusted.
func TestAMovedPackageCacheIsReadWhereItWasMoved(t *testing.T) {
	deb := TxnOp{Name: "openssl", Arch: "amd64", To: "3.0.15-1~deb12u1"}
	// apt: a nested block in a drop-in, a relative archives directory under it.
	sys := newMemSys()
	sys.addFile("/etc/apt/apt.conf.d/50cache", []byte("// moved\nDir {\n  Cache \"/srv/apt-cache/\"; /* big disk */\n};\n"))
	sys.addFile("/etc/apt/apt.conf.d/60archives", []byte("Dir::Cache::archives \"debs\";\n"))
	sys.addFile("/etc/apt/apt.conf.d/99ignored.disabled", []byte("Dir::Cache \"/nowhere\";\n"))
	sys.addFile("/srv/apt-cache/debs/"+CachedFileName(PMApt, deb), []byte("!<arch>\n"))
	sys.addFile("/var/cache/apt/archives/"+CachedFileName(PMApt, deb), []byte("!<arch>\n"))
	if got := configuredCacheRoots(sys, PMApt); len(got) != 1 || got[0] != "/srv/apt-cache/debs" {
		t.Fatalf("apt root: %v", got)
	}
	if _, v, _ := VerifyCache(sys, PMApt, []TxnOp{deb}); v == nil || !*v {
		t.Fatalf("apt moved: %v", v)
	}
	// The moved directory without the file: missing, even though the default has one.
	sys.remove("/srv/apt-cache/debs/" + CachedFileName(PMApt, deb))
	if _, v, missing := VerifyCache(sys, PMApt, []TxnOp{deb}); v == nil || *v || len(missing) != 1 {
		t.Fatalf("a stale file in the default directory is not the download: %v %v", v, missing)
	}
	// apt.conf is read after the drop-ins and an absolute archives wins over its parents.
	sys.addFile("/etc/apt/apt.conf", []byte("Dir::Cache::archives \"/mnt/archives/\";\n"))
	if got := configuredCacheRoots(sys, PMApt); len(got) != 1 || got[0] != "/mnt/archives" {
		t.Fatalf("apt.conf: %v", got)
	}
	// No configuration: the default.
	if got := configuredCacheRoots(newMemSys(), PMApt); len(got) != 1 || got[0] != "/var/cache/apt/archives" {
		t.Fatalf("apt default: %v", got)
	}

	rpm := TxnOp{Name: "openssl-libs", Arch: "x86_64", To: "1:3.2.2-6.el9_5"}
	d4 := newMemSys()
	d4.addFile("/etc/dnf/dnf.conf", []byte("[main]\ngpgcheck=1\ncachedir=/data/dnf\n"))
	d4.addFile("/data/dnf/baseos-0123/packages/"+CachedFileName(PMDnf4, rpm), []byte("rpm"))
	if _, v, _ := VerifyCache(d4, PMDnf4, []TxnOp{rpm}); v == nil || !*v {
		t.Fatalf("dnf 4 cachedir: %v", v)
	}
	d5 := newMemSys()
	d5.addFile("/etc/dnf/dnf.conf", []byte("[main]\ncachedir=/home/x/.cache\n"))
	d5.addFile("/etc/dnf/libdnf5.conf.d/20-cache.conf", []byte("[main]\nsystem_cachedir=/data/libdnf5\n"))
	if got := configuredCacheRoots(d5, PMDnf5); len(got) != 1 || got[0] != "/data/libdnf5" {
		t.Fatalf("dnf 5 prefers system_cachedir: %v", got)
	}
	y := newMemSys()
	y.addFile("/etc/yum.conf", []byte("[main]\ncachedir=/data/yum/$basearch/$releasever\n"))
	if got := configuredCacheRoots(y, PMYum); len(got) != 1 || got[0] != "/data/yum" {
		t.Fatalf("yum variables are searched from before them: %v", got)
	}
	z := newMemSys()
	z.addFile("/etc/zypp/zypp.conf", []byte("[main]\ncachedir = /data/zypp\n"))
	z.addFile("/data/zypp/packages/repo-oss/x86_64/vim-9.1.0836-1.1.x86_64.rpm", []byte("rpm"))
	if _, v, _ := VerifyCache(z, PMZypper, []TxnOp{{Name: "vim", Arch: "x86_64", To: "9.1.0836-1.1"}}); v == nil || !*v {
		t.Fatalf("zypper cachedir/packages: %v", v)
	}
	z.addFile("/etc/zypp/zypp.conf", []byte("[main]\ncachedir = /data/zypp\npackagesdir = /pkgs\n"))
	if got := configuredCacheRoots(z, PMZypper); len(got) != 1 || got[0] != "/pkgs" {
		t.Fatalf("zypper packagesdir: %v", got)
	}
	// Never the whole machine, never a relative path.
	for _, bad := range []string{"/", "relative/dir", "/$x/y", ""} {
		b := newMemSys()
		b.addFile("/etc/dnf/dnf.conf", []byte("[main]\ncachedir="+bad+"\n"))
		if got := configuredCacheRoots(b, PMDnf4); len(got) != 1 || got[0] != "/var/cache/dnf" {
			t.Fatalf("%q: %v", bad, got)
		}
	}
}
