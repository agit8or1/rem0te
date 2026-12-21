//go:build linux

package linuxworker

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
)

// The check after a reboot (0.261, §263, pm.linux-reboot-verify).
//
// linux.reboot@1 keeps a record of the computer before it schedules the
// reboot: its boot id, kernel, the kernel the reboot is for and the units
// that must be active afterwards. On each poll, while that record exists,
// the worker reads the computer again (a fresh, read-only scan: no
// repository refresh, nothing installed or restarted) and, once the boot id
// has changed (or the reboot is overdue and it has not), signs what it found
// with this computer's device key and posts it to
// POST /linux-updates/reboot-check. The portal verifies the signature under
// the key pinned for this computer and decides again from the facts. The
// record is removed once the portal has it (or says it never will take it),
// and never before: until then a second reboot is refused on this computer.
//
// Nothing here acts on a failed check. A computer that came back wrong is
// left as it is for a person (docs/linux-updates.md#failed-reboot-recovery).

const RebootCheckPath = "/linux-updates/reboot-check"

type rebootCheckBody struct {
	EndpointID  string         `json:"endpointId"`
	AgentSecret string         `json:"agentSecret"`
	Signed      *devsig.Signed `json:"signed"`
}

// rebootCheck returns what it did, for the summary.
func (o *Options) rebootCheck(id Identity, endpointID string) string {
	if o.Ops == nil {
		return ""
	}
	rec, ok := action.ReadRebootRecord(o.StateDir)
	if !ok {
		return ""
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	c, ready := action.BuildRebootCheck(rec, o.Ops, endpointID, id.Digest(), now)
	if !ready {
		if c.Rebooted {
			rec.Checks++
			_ = action.WriteRebootRecord(o.StateDir, rec)
		}
		return "waiting"
	}
	key, err := devsig.Load(o.StateDir)
	if err != nil {
		o.logf("reboot check for %s: no device key: %v", rec.JobID, err)
		return "no_key"
	}
	signed, err := devsig.Sign(key, action.RebootCheckPrefix, c)
	if err != nil {
		return "sign_failed"
	}
	b, _ := json.Marshal(rebootCheckBody{EndpointID: endpointID, AgentSecret: id.Secret, Signed: signed})
	hc := o.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Post(id.APIBase+RebootCheckPath, "application/json", bytes.NewReader(b))
	if err != nil {
		o.logf("reboot check for %s: %v", rec.JobID, err)
		return "post_failed"
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	resp.Body.Close()
	switch {
	case resp.StatusCode == 200:
		_ = action.ClearRebootRecord(o.StateDir)
		o.logf("reboot check for %s reported: verified=%v %v", rec.JobID, c.Verified, c.Failures)
		if c.Verified {
			return "reported_verified"
		}
		return "reported_failed"
	case resp.StatusCode == 400 || resp.StatusCode == 404 || resp.StatusCode == 409:
		// The portal has no reboot waiting for this check (already
		// decided, or never requested): keeping the record would block
		// every later reboot for nothing.
		_ = action.ClearRebootRecord(o.StateDir)
		o.logf("reboot check for %s: the portal answered %d; record cleared", rec.JobID, resp.StatusCode)
		return "not_taken"
	default:
		o.logf("reboot check for %s: HTTP %d; will retry", rec.JobID, resp.StatusCode)
		return "retry"
	}
}
