//go:build linux

package linuxworker

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxfixture"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// The bridge between linux.packages.* and the package library (0.259,
// §261), over the transcribed debian12/worker fixtures and a portal that
// checks the signed scan statement as /linux-updates/scan does.

type scanPortal struct {
	mu     sync.Mutex
	t      *testing.T
	posts  []linuxpkg.ScanStatement
	status int
}

func (s *scanPortal) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path != "/api/v1"+ScanPath {
		http.NotFound(w, r)
		return
	}
	var body struct {
		EndpointID  string         `json:"endpointId"`
		AgentSecret string         `json:"agentSecret"`
		Signed      devsig.Signed  `json:"signed"`
		Extra       map[string]any `json:"-"`
	}
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil || body.EndpointID != "ep-linux01" || body.AgentSecret != secret {
		w.WriteHeader(401)
		return
	}
	b, err := devsig.Open(&body.Signed, body.Signed.Key, devsig.LinuxScanPrefix)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	if _, err := devsig.Open(&body.Signed, body.Signed.Key, devsig.ScanPrefix); err == nil {
		s.t.Error("a Linux scan verified under the Windows scan prefix")
	}
	var st linuxpkg.ScanStatement
	if err := json.Unmarshal(b, &st); err != nil {
		w.WriteHeader(400)
		return
	}
	s.posts = append(s.posts, st)
	if s.status != 0 {
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(`{"code":"scan_not_newer","message":"A newer scan is already stored"}`))
		return
	}
	_, _ = w.Write([]byte(`{"success":true,"data":{"accepted":true}}`))
}

func bridge(t *testing.T, scenario string, sp *scanPortal) (*packages, *linuxfixture.Runner) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(sp.handler))
	t.Cleanup(srv.Close)
	sys, run, err := linuxfixture.Load("../linuxpkg/testdata/" + scenario)
	if err != nil {
		t.Fatal(err)
	}
	o := &Options{StateDir: t.TempDir(), PkgSys: sys, PkgRun: run, Sleep: func(time.Duration) {}, Now: func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }}
	id := Identity{APIBase: srv.URL + "/api/v1", ManagementID: mgmt, Secret: secret}
	return &packages{o: o, id: id, endpointID: "ep-linux01"}, run
}

func TestScanPostsTheSignedStatementForThisComputer(t *testing.T) {
	sp := &scanPortal{t: t}
	p, _ := bridge(t, "debian12/worker", sp)
	out := p.Scan("scan", nil, false)
	if out.Outcome != "succeeded" || out.Result.Scan == nil || !out.Result.Scan.Posted || len(sp.posts) != 1 {
		t.Fatalf("scan: %+v posts %d", out, len(sp.posts))
	}
	st := sp.posts[0]
	if st.Schema != linuxpkg.ScanSchema || st.EndpointID != "ep-linux01" || st.Identity != action.SecretSHA256(secret) || st.PM.Kind != linuxpkg.PMApt {
		t.Fatalf("statement: %+v", st)
	}
	// A portal that refuses it: the scan is not a success.
	sp2 := &scanPortal{t: t, status: 409}
	p2, _ := bridge(t, "debian12/worker", sp2)
	if out := p2.Scan("scan", nil, false); out.Outcome != "failed" || out.Reason != "scan_post_failed" || !strings.Contains(*out.Result.Scan.PostError, "scan_not_newer") {
		t.Fatalf("refused scan: %+v", out)
	}
}

func TestPreviewThenInstallThroughTheBridge(t *testing.T) {
	sp := &scanPortal{t: t}
	p, _ := bridge(t, "debian12/worker", sp)
	pv := p.Scan("preview", []action.LinuxPkgRef{{Name: "openssl", Arch: "amd64", Version: "3.0.15-1~deb12u1"}}, false)
	if pv.Outcome != "succeeded" || pv.Result.ManifestSha256 == nil || string(pv.Result.Manifest) == "null" || !pv.Result.Scan.Posted {
		t.Fatalf("preview: %+v", pv)
	}
	// The plan carries the manifest exactly as the preview returned it.
	p2, run := bridge(t, "debian12/worker", sp)
	in := p2.Transaction(pv.Result.Manifest, nil)
	if in.Outcome != "succeeded" || in.Result.Verified == nil || !*in.Result.Verified || in.Result.VerifiedBy == nil || *in.Result.VerifiedBy != "package-db" {
		t.Fatalf("install: %+v", in)
	}
	if *in.Result.ManifestSha256 != *pv.Result.ManifestSha256 || in.Result.Scan == nil || !in.Result.Scan.Posted {
		t.Fatalf("install names the approved hash and posts a fresh scan: %+v", in.Result)
	}
	installs := 0
	for _, c := range run.Ran {
		if c.Install {
			installs++
		}
	}
	if installs != 1 {
		t.Fatalf("installs %d", installs)
	}
	// The same manifest on a computer whose transaction changed runs nothing.
	p3, run3 := bridge(t, "debian12/worker/changed", sp)
	ch := p3.Transaction(pv.Result.Manifest, nil)
	if ch.Outcome != "refused" || ch.Reason != linuxpkg.ErrTransactionChange || len(ch.Result.Changes) == 0 || ch.Result.Scan != nil {
		t.Fatalf("changed: %+v", ch)
	}
	for _, c := range run3.Ran {
		if c.Install {
			t.Fatalf("ran %v", c.Argv())
		}
	}
	// A manifest that does not decode is refused.
	if bad := p3.Transaction(json.RawMessage(`{"schema":"rem0te-linux-txn/1","x":1}`), nil); bad.Outcome != "refused" || bad.Reason != linuxpkg.ErrManifestInvalid {
		t.Fatalf("bad manifest: %+v", bad)
	}
}

func TestTheSimulatorsEmptyMachineManagesNothing(t *testing.T) {
	sp := &scanPortal{t: t}
	srv := httptest.NewServer(http.HandlerFunc(sp.handler))
	defer srv.Close()
	o := &Options{StateDir: t.TempDir(), PkgSys: linuxfixture.Empty(), PkgRun: &linuxfixture.Runner{}}
	p := &packages{o: o, id: Identity{APIBase: srv.URL + "/api/v1", Secret: secret}, endpointID: "ep-linux01"}
	if out := p.Refresh(); out.Outcome != "failed" || out.Reason != linuxpkg.ErrUnsupported {
		t.Fatalf("refresh on nothing: %+v", out)
	}
	if out := p.Scan("scan", nil, false); out.Outcome != "failed" || out.Reason != linuxpkg.ErrNoPackageManager {
		t.Fatalf("scan on nothing: %+v", out)
	}
}
