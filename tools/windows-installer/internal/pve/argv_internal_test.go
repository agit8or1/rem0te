//go:build linux

package pve

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestArgvShapesAreClosed(t *testing.T) {
	ok := [][]string{
		{"pvesh", "get", "/cluster/status", "--output-format", "json"},
		{"pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/lxc/200/status/current", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve-2/qemu/100/config", "--output-format", "json"},
		{"pvecm", "status"},
		{"ha-manager", "status"},
		{"ha-manager", "crm-command", "node-maintenance", "enable", "pve1"},
		{"ceph", "status", "--format", "json"},
		{"qm", "migrate", "101", "pve3", "--online", "1"},
		{"pct", "migrate", "200", "pve2", "--restart", "1"},
		{"pct", "reboot", "200", "--timeout", "120"},
		{"pct", "exec", "200", "--", "/usr/bin/apt-get", "-s", "-q", "dist-upgrade"},
	}
	bad := [][]string{
		{"pvesh", "create", "/nodes/pve1/execute", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/execute", "--output-format", "json"},
		{"pvesh", "get", "/access/users", "--output-format", "json"},
		{"pvesh", "get", "/cluster/status"},
		{"pvesh", "get", "/cluster/status", "--type", "vm", "--output-format", "json"},
		{"pvecm", "expected", "1"},
		{"pvecm", "delnode", "pve2"},
		{"ha-manager", "crm-command", "node-maintenance", "enable", "pve1;reboot"},
		{"ha-manager", "remove", "vm:100"},
		{"ceph", "osd", "set", "noout"},
		{"qm", "migrate", "99", "pve3", "--online", "1"},
		{"qm", "guest", "exec", "100", "--", "/bin/sh"},
		{"qm", "migrate", "101", "pve3", "--online", "1", "--force"},
		{"pct", "exec", "200", "--", "/bin/sh", "-c", "id"},
		{"pct", "exec", "200", "--", "/usr/bin/env", "sh"},
		{"pct", "exec", "200", "/usr/bin/apt-get", "update"},
		{"pct", "enter", "200"},
		{"pct", "set", "200", "--unprivileged", "0"},
		{"pct", "migrate", "200", "pve2"},
		{"pct", "exec", "200", "--", "/usr/bin/apt-get", "up\ndate"},
	}
	for _, a := range ok {
		if err := checkArgv(toolOf(a[0]), ToolPaths[toolOf(a[0])], a[1:]); err != nil {
			t.Errorf("refused %v: %v", a, err)
		}
	}
	for _, a := range bad {
		if err := checkArgv(toolOf(a[0]), ToolPaths[toolOf(a[0])], a[1:]); err == nil {
			t.Errorf("allowed %v", a)
		}
	}
	if err := checkArgv(ToolPct, "/tmp/pct", []string{"reboot", "200", "--timeout", "120"}); err == nil {
		t.Error("a path outside the allowlist")
	}
	for _, p := range ToolPaths {
		if !filepath.IsAbs(p) {
			t.Errorf("%s is not absolute", p)
		}
	}
}

// The container's root through os.Root: an absolute link, or one that climbs
// out, is refused, never followed onto the node; owners map through uid_map.
func TestProcRootStaysInsideTheContainer(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	host := filepath.Join(dir, "host-secret")
	must(os.WriteFile(host, []byte("node credentials"), 0o600))
	ct := filepath.Join(dir, "ct")
	must(os.MkdirAll(filepath.Join(ct, "etc"), 0o755))
	must(os.WriteFile(filepath.Join(ct, "etc", "machine-id"), []byte("3f1c2b4a5d6e7f8091a2b3c4d5e6f708\n"), 0o644))
	must(os.Symlink(host, filepath.Join(ct, "etc", "os-release")))
	must(os.Symlink("../../host-secret", filepath.Join(ct, "etc", "climb")))
	must(os.Symlink("machine-id", filepath.Join(ct, "etc", "relative")))
	r, err := os.OpenRoot(ct)
	must(err)
	p := &ProcRoot{root: r, uids: [][3]int64{{0, int64(os.Getuid()), 1}}}
	defer p.Close()
	if b, err := p.ReadFile("/etc/machine-id"); err != nil || len(b) != 33 {
		t.Fatalf("machine-id: %v", err)
	}
	if b, err := p.ReadFile("/etc/relative"); err != nil || len(b) != 33 {
		t.Fatalf("a link inside the container: %v", err)
	}
	for _, path := range []string{"/etc/os-release", "/etc/climb", "/../host-secret", "/etc/../../host-secret"} {
		if b, err := p.ReadFile(path); err == nil {
			t.Errorf("%s read %q from outside the container", path, b)
		}
	}
	if fi, err := p.Stat("/etc/machine-id"); err != nil || fi.UID != 0 {
		t.Errorf("a file owned by the mapped uid is the container's root's: %+v %v", fi, err)
	}
	p.uids = nil
	if fi, _ := p.Stat("/etc/machine-id"); fi.UID != -1 {
		t.Errorf("an unmapped owner is unknown: %d", fi.UID)
	}
	if _, err := p.ReadFile("etc/machine-id"); err == nil {
		t.Error("a relative path")
	}
}

func TestBoundedDiscoveryInts(t *testing.T) {
	for _, v := range []any{0.0, "0"} {
		if n := jBoundedInt(v, 0, math.MaxInt32); n == nil || *n != 0 {
			t.Errorf("lost standalone node ID %v", v)
		}
		if jBoundedInt(v, 1, 4096) != nil || jBoundedInt(v, 2, math.MaxInt32) != nil {
			t.Error("standalone ID accepted as CPU count or process ID")
		}
	}
	for _, v := range []any{nil, true, "1.5", 1.5, 0.0, "-1", "2147483648", 2147483648.0, "9223372036854775808"} {
		if n := jBoundedInt(v, 1, math.MaxInt32); n != nil {
			t.Errorf("accepted %v as %d", v, *n)
		}
	}
	for _, v := range []any{4096.0, "4096"} {
		if n := jBoundedInt(v, 1, 4096); n == nil || *n != 4096 {
			t.Errorf("rejected CPU limit %v", v)
		}
	}
	for _, v := range []any{4097.0, "4097", 4096.5} {
		if jBoundedInt(v, 1, 4096) != nil {
			t.Errorf("accepted invalid CPU count %v", v)
		}
	}
	if n := jint("4294967296"); n == nil || *n != 4294967296 {
		t.Error("large memory value was narrowed")
	}
}
