package pve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// LXC Method B (0.275, §280): the node's worker manages a container it
// hosts, with no Rem0te agent inside it. Every command inside the container
// is `pct exec <ctid> -- <path> <args>`, where <path> is one of the package
// library's own allowlisted tools (checkArgv), never a shell. The files the
// package library reads are read from the container's own root through
// /proc/<init pid>/root with os.Root, which refuses any path or link that
// leads out of it (procroot_linux.go).
//
// A container is acted on only when it is on this node, running, not a
// template and not locked (a backup, snapshot or migration holds a lock):
// a stopped container is never started to be patched. Its identity is a
// fingerprint of its own /etc/machine-id and its CTID, so a new container
// that reuses an old CTID is not the old one. A container with Rem0te's
// management worker installed inside it (Method A) is refused: one
// container is never managed through both.

// CT is a container this worker may act on now.
type CT struct {
	CTID      string
	Node      string
	PID       int
	HAManaged bool
}

// CTRefusal codes.
const (
	CTNotOnNode       = "ct_not_on_this_node"
	CTNotRunning      = "ct_not_running"
	CTTemplate        = "ct_template"
	CTLocked          = "ct_locked"
	CTIdentityChanged = "ct_identity_changed"
	CTIdentityUnknown = "ct_identity_unknown"
	CTManagedInside   = "managed_in_container"
	CTNodeMaintenance = "node_in_maintenance"
)

// LocalNode is this worker's node name, from /cluster/status.
func LocalNode(ctx context.Context, h Host) (string, *Refusal) {
	c, err := pveshGet(h.Sys, "/cluster/status")
	out, msg := run(ctx, h.Run, c, err)
	var st []map[string]any
	if msg != "" || json.Unmarshal(out, &st) != nil {
		return "", &Refusal{"discovery_failed", "pvesh get /cluster/status: " + msg}
	}
	for _, e := range st {
		if jstr(e["type"]) == "node" {
			if l := jbool(e["local"]); l != nil && *l && ValidNode(jstr(e["name"])) {
				return jstr(e["name"]), nil
			}
		}
	}
	return "", &Refusal{"discovery_failed", "/cluster/status names no local node"}
}

// LocateCT finds a container on this node and checks it may be acted on.
func LocateCT(ctx context.Context, h Host, ctid string) (CT, *Refusal) {
	if !ValidVMID(ctid) {
		return CT{}, &Refusal{"params_not_allowed", "not a CTID"}
	}
	node, r := LocalNode(ctx, h)
	if r != nil {
		return CT{}, r
	}
	c, err := pveshGet(h.Sys, "/nodes/"+node+"/lxc/"+ctid+"/status/current")
	out, msg := run(ctx, h.Run, c, err)
	if msg != "" {
		// pvesh answers an error for a CTID whose configuration is not on this node: moved away, or gone.
		return CT{}, &Refusal{CTNotOnNode, "container " + ctid + " is not on " + node + " (moved to another node, or removed): " + clip(msg)}
	}
	var st map[string]any
	if json.Unmarshal(out, &st) != nil {
		return CT{}, &Refusal{"discovery_failed", "the container's status does not parse"}
	}
	if t := jbool(st["template"]); t != nil && *t {
		return CT{}, &Refusal{CTTemplate, "container " + ctid + " is a template: templates are never patched"}
	}
	if l := jstr(st["lock"]); l != "" {
		return CT{}, &Refusal{CTLocked, "container " + ctid + " is locked (" + clean(l) + "): a backup, snapshot or migration holds it"}
	}
	if jstr(st["status"]) != "running" {
		return CT{}, &Refusal{CTNotRunning, "container " + ctid + " is " + clean(jstr(st["status"])) + ": a stopped container is never started to be patched"}
	}
	pid := jPositiveInt(st["pid"], math.MaxInt32)
	if pid == nil || *pid < 2 {
		return CT{}, &Refusal{"discovery_failed", "container " + ctid + " has no init process id"}
	}
	ct := CT{CTID: ctid, Node: node, PID: *pid}
	if ha, ok := st["ha"].(map[string]any); ok {
		if m := jbool(ha["managed"]); m != nil && *m {
			ct.HAManaged = true
		}
	}
	// Never a guest operation while its host is in maintenance (simultaneous host and guest maintenance).
	if hc, err := command(h.Sys, ToolHaManager, time.Minute, "status"); err == nil {
		res := h.Run.Run(ctx, hc)
		if res.Err == nil && res.Exit == 0 {
			for _, l := range strings.Split(string(res.Stdout), "\n") {
				if m := haLRM.FindStringSubmatch(strings.TrimSpace(l)); m != nil && m[1] == node && strings.HasPrefix(m[2], "maintenance") {
					return CT{}, &Refusal{CTNodeMaintenance, node + " is in maintenance mode: its containers are not patched or restarted until it is back"}
				}
			}
		}
	}
	return ct, nil
}

// CTRunner runs the package library's commands inside one container through
// `pct exec`. The host runner re-checks the argv (checkArgv) before it runs.
type CTRunner struct {
	Host    linuxpkg.Runner
	HostSys linuxpkg.System
	CTID    string
	// Ran: every inner argv asked for, for the result's evidence.
	Ran []linuxpkg.Cmd
}

func (c *CTRunner) Run(ctx context.Context, in linuxpkg.Cmd) linuxpkg.Result {
	c.Ran = append(c.Ran, in)
	if !ValidVMID(c.CTID) || !innerToolPath(in.Path) {
		return linuxpkg.Result{Exit: -1, Err: ErrArgv}
	}
	args := append([]string{"exec", c.CTID, "--", in.Path}, in.Args...)
	cmd, err := command(c.HostSys, ToolPct, in.Timeout, args...)
	if err != nil {
		return linuxpkg.Result{Exit: -1, Err: err}
	}
	cmd.Install = in.Install
	return c.Host.Run(ctx, cmd)
}

var machineIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Fingerprint is a container's identity: sha256 over its CTID and its own
// /etc/machine-id (never the id itself, which leaves the node only hashed).
// "" when the machine id cannot be read: then nothing that changes the
// container is done.
func Fingerprint(ct linuxpkg.System, ctid string) string {
	b, err := ct.ReadFile("/etc/machine-id")
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if !machineIDRE.MatchString(id) {
		return ""
	}
	sum := sha256.Sum256([]byte("rem0te-pve-ct-fingerprint-v1\n" + ctid + "\n" + id))
	return hex.EncodeToString(sum[:])
}

// WorkerUnitPath is where the Linux installer puts the management worker's
// unit (apps/api public/posix-installers.ts): inside a container, Method A.
const WorkerUnitPath = "/etc/systemd/system/rem0te-linux-worker.service"

// ManagedInside reports whether the container runs Rem0te's management
// worker itself (Method A). Unknown counts as managed: a container that
// cannot be read is not patched from outside either.
func ManagedInside(ct linuxpkg.System) bool {
	if _, err := ct.Lstat(WorkerUnitPath); err == nil {
		return true
	}
	if _, err := ct.Lstat("/etc/systemd/system"); err != nil {
		if _, err2 := ct.Lstat("/etc"); err2 != nil {
			return true
		}
	}
	return false
}

// RebootCT restarts one container: `pct reboot <ctid> --timeout 120`. ""
// when pct accepted it.
func RebootCT(ctx context.Context, h Host, ctid string) string {
	if !ValidVMID(ctid) {
		return "not a CTID"
	}
	return h.runPve(ctx, ToolPct, 5*time.Minute, "reboot", ctid, "--timeout", "120")
}
