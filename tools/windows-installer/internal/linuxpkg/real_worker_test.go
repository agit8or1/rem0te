//go:build linuxpkg_real && linux

package linuxpkg_test

// The worker's install path on a real package manager (0.259, §261,
// pm.linux-worker-real-distros), in the same throwaway container as
// TestRealPackageManager (.github/workflows/linux-packages.yml). It makes
// its own approval key and signs a linux.packages.install@1 plan locally,
// then runs it through internal/action.Run (the verifier the worker runs:
// signature, catalog, target, window, artifact, two approvers) and
// internal/linuxworker's package bridge: the preview's exact manifest, the
// preflight, the re-simulation, the package manager through the library's
// argv, and the package-database verification. The portal is a loopback
// stand-in that accepts the signed scan statements. Nothing here is a
// managed machine: it is automated testing in CI, never lab evidence.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxworker"
)

type realPlatform struct{ secret string }

func (realPlatform) ServiceState(string) (string, error) { return "", fmt.Errorf("not here") }
func (realPlatform) StartService(string) error           { return fmt.Errorf("not here") }
func (realPlatform) ProductType() (int, error)           { return 3, nil }
func (p realPlatform) DeviceIdentity() (string, string, error) {
	return "", action.SecretSHA256(p.secret), nil
}
func (realPlatform) SelfSHA256() (string, error) { return realSelf, nil }
func (realPlatform) Sleep(d time.Duration)       { time.Sleep(d) }

const (
	realSelf   = "ab00000000000000000000000000000000000000000000000000000000c1c1"
	realSecret = "ci-device-secret-for-the-real-distro-worker-test"
	realMgmt   = "rm-0123456789abcdef0123456789abcdef"
	realEP     = "ci-endpoint-real"
	realJob    = "0123456789abcdef0123456789abcd01"
)

func gate(t *testing.T, state, detail string) {
	if p := os.Getenv("LINUXPKG_WORKER_RESULT"); p != "" {
		if err := linuxpkg.WriteGateTo(p, state, detail); err != nil {
			t.Errorf("writing the result: %v", err)
		}
	}
}

func TestRealWorkerInstallPath(t *testing.T) {
	if !linuxpkg.InThrowawayContainer() {
		t.Fatal("refusing to run: this test changes packages and runs only as root in a throwaway container (LINUXPKG_REAL_CONTAINER=1 and /.dockerenv)")
	}
	art := action.WorkerArtifacts[runtime.GOARCH]
	if art == "" {
		gate(t, "WARNING", "no worker build target for "+runtime.GOARCH+"; the worker install path was NOT RUN")
		t.Skip("no worker target for this architecture")
	}
	sys := linuxpkg.Host()
	det := linuxpkg.Detect(t.Context(), sys, linuxpkg.ExecRunner{Sys: sys})
	pkg, oldV, _, reason := linuxpkg.PrepareDowngrade(t, det.PM)
	if pkg == "" {
		gate(t, "WARNING", fmt.Sprintf("%s %s: the worker install path was NOT RUN: %s", det.OS.ID, det.OS.VersionID, reason))
		t.Skipf("worker install path NOT RUN: %s", reason)
	}
	// The loopback portal: it accepts the signed scan statements and nothing else.
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1"+linuxworker.ScanPath {
			http.NotFound(w, r)
			return
		}
		posts++
		_, _ = w.Write([]byte(`{"success":true,"data":{"accepted":true}}`))
	}))
	defer srv.Close()
	wo := &linuxworker.Options{StateDir: t.TempDir()}
	pk := linuxworker.NewPackages(wo, linuxworker.Identity{APIBase: srv.URL + "/api/v1", ManagementID: realMgmt, Secret: realSecret}, realEP)

	// Preview the package at the candidate the scan reports.
	a, err := linuxpkg.NewAdapter(linuxpkg.Env{Sys: sys, Run: linuxpkg.ExecRunner{Sys: sys}, Det: det})
	if err != nil {
		t.Fatal(err)
	}
	ups, _ := a.Upgradable(t.Context())
	var cand, arch string
	for _, u := range ups {
		if u.Name == pkg {
			cand, arch = u.Candidate, u.Arch
		}
	}
	if arch == "" {
		arch = "all"
	}
	if cand == "" {
		t.Fatalf("%s is not listed as upgradable after the downgrade to %s", pkg, oldV)
	}
	pv := pk.Scan("preview", []action.LinuxPkgRef{{Name: pkg, Arch: arch, Version: cand}}, false)
	t.Logf("preview: %s %s %s\n%s", pv.Outcome, pv.Reason, pv.Detail, pv.Result.Manifest)
	if pv.Outcome != "succeeded" || pv.Result.ManifestSha256 == nil {
		t.Fatalf("preview: %+v", pv)
	}
	var manifest map[string]any
	if err := json.Unmarshal(pv.Result.Manifest, &manifest); err != nil {
		t.Fatal(err)
	}

	// A plan signed here with a key made here, approved by two approvers.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	kid := hex.EncodeToString(sum[:])[:16]
	now := time.Now().UTC()
	signed := now.Add(-time.Minute).Format(time.RFC3339Nano)
	plan := map[string]any{
		"schema": action.PlanSchema, "jobId": realJob,
		"action":   map[string]any{"id": "linux.packages.install", "version": 1},
		"artifact": map[string]any{"target": art, "sha256": realSelf},
		"params":   map[string]any{"manifest": manifest, "bandwidthKBps": nil},
		"targets": []any{map[string]any{"endpointId": realEP, "businessId": "biz-cicicici", "businessName": "CI", "hostname": "container",
			"deviceClass": "SERVER", "rustdeskId": "", "managementId": realMgmt, "deviceSecretSha256": action.SecretSHA256(realSecret)}},
		"requestedBy": map[string]any{"userId": "user-requester", "name": "CI", "via": "portal"},
		"origin":      map[string]any{"kind": "technician", "ticketRef": nil},
		"reason":      "real-distro worker install path",
		"policy":      map[string]any{"risk": "high", "approvalsRequired": 2, "customerSignoff": false},
		"window":      map[string]any{"notBefore": now.Add(-time.Hour).Format(time.RFC3339Nano), "notAfter": now.Add(time.Hour).Format(time.RFC3339Nano)},
		"createdAt":   now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		"approvers": []any{
			map[string]any{"userId": "user-approver1", "name": "A1", "role": "approver", "credentialSha256": realSelf, "at": signed},
			map[string]any{"userId": "user-approver2", "name": "A2", "role": "approver", "credentialSha256": realSelf, "at": signed},
		},
		"signedAt": signed,
	}
	pb, _ := json.Marshal(plan)
	sig := ed25519.Sign(priv, append([]byte(action.SigningPrefix), pb...))
	env, _ := json.Marshal(map[string]any{"schema": action.EnvelopeSchema, "kid": kid, "plan": base64.StdEncoding.EncodeToString(pb), "sig": base64.StdEncoding.EncodeToString(sig)})
	opts := action.Options{
		StateDir: wo.StateDir, Keys: []action.Key{{Kid: kid, Ed25519: base64.StdEncoding.EncodeToString(pub)}}, Platform: realPlatform{realSecret},
		Worker:    &action.Worker{EndpointID: realEP, ManagementID: realMgmt, ArtifactTarget: art},
		LinuxPkgs: pk,
	}
	// First delivery must fail closed without consuming the job. Deliver
	// the same plan again with a fresh statement from our test signer.
	waiting, err := action.Run(realJob, env, opts)
	if err != nil || waiting.Outcome != "refused" || waiting.Reason != "revocations_stale" {
		t.Fatalf("missing revocations: %+v, err: %v", waiting, err)
	}
	if got := linuxpkg.InstalledVersionOf(t, det.PM, pkg); got == "" || a.Compare(got, oldV) != 0 {
		t.Fatalf("package changed before a fresh statement: got %q, want %q", got, oldV)
	}
	statement, err := json.Marshal(map[string]any{
		"schema": action.RevocationSchema, "seq": 0, "asOf": now.Format(time.RFC3339Nano),
		"scripts": []string{}, "software": []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	revSig := ed25519.Sign(priv, append([]byte(action.RevocationPrefix), statement...))
	opts.Revocations, err = json.Marshal(map[string]any{
		"schema": action.RevocationEnvelopeSchema, "kid": kid,
		"statement": base64.StdEncoding.EncodeToString(statement), "sig": base64.StdEncoding.EncodeToString(revSig),
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := action.Run(realJob, env, opts)
	if err != nil {
		t.Fatal(err)
	}
	rj, _ := json.MarshalIndent(r, "", " ")
	t.Logf("result:\n%s", rj)
	got := linuxpkg.InstalledVersionOf(t, det.PM, pkg)
	if r.Outcome != "succeeded" || r.LinuxPackages == nil || r.LinuxPackages.Verified == nil || !*r.LinuxPackages.Verified {
		gate(t, "FAIL", fmt.Sprintf("%s %s: the worker's install of %s %s -> %s: %s %s (database: %q)", det.OS.ID, det.OS.VersionID, pkg, oldV, cand, r.Outcome, r.Reason, got))
		t.Fatalf("worker install: %s %s", r.Outcome, r.Reason)
	}
	if got == "" || a.Compare(got, cand) != 0 {
		gate(t, "FAIL", fmt.Sprintf("%s: the worker said verified, but the package database says %q", pkg, got))
		t.Fatalf("the package database says %s is %q, not %s", pkg, got, cand)
	}
	// The same plan again is answered from the journal: never run twice.
	r2, _ := action.Run(realJob, env, action.Options{StateDir: wo.StateDir, Keys: []action.Key{{Kid: kid, Ed25519: base64.StdEncoding.EncodeToString(pub)}}, Platform: realPlatform{realSecret},
		Worker: &action.Worker{EndpointID: realEP, ManagementID: realMgmt, ArtifactTarget: art}, LinuxPkgs: pk})
	if r2.Outcome != "succeeded" {
		t.Fatalf("replay: %+v", r2)
	}
	gate(t, "PASS", fmt.Sprintf("%s %s: a locally signed linux.packages.install@1 plan ran through internal/action and the worker's package bridge: %s %s -> %s, verified from the package database; %d signed scan(s) posted to a loopback stand-in", det.OS.ID, det.OS.VersionID, pkg, oldV, got, posts))
}
