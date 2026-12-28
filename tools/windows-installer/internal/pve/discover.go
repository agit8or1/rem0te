package pve

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// DiscoverySchema is the signed statement a node's worker posts (§278).
const DiscoverySchema = "rem0te-pve-discovery/1"

// Bounds, the portal's too (proxmox/pve-model.ts).
const (
	MaxNodes       = 64
	MaxGuests      = 2000
	MaxLocalDetail = 400
	MaxChecks      = 64
)

// Discovery is rem0te-pve-discovery/1. Unknown is null, never "fine": a
// cluster whose quorum could not be read is Quorate nil, and every safety
// rule refuses on nil (safety.go).
type Discovery struct {
	Schema       string   `json:"schema"`
	EndpointID   string   `json:"endpointId"`
	Identity     string   `json:"identity"`
	DiscoveredAt string   `json:"discoveredAt"`
	Node         string   `json:"node"`
	PveVersion   *string  `json:"pveVersion"`
	Cluster      *Cluster `json:"cluster"`
	Nodes        []Node   `json:"nodes"`
	HA           *HA      `json:"ha"`
	Ceph         *Ceph    `json:"ceph"`
	Guests       []Guest  `json:"guests"`
	Tasks        *Tasks   `json:"tasks"`
	// Backups (0.276, §281): backup and snapshot evidence (backups.go); null when the guests could not be read.
	Backups *Backups `json:"backups"`
	// Space (0.305.2, space.go): this node's storages, their configuration and thin pools; null when not read.
	Space  *Space      `json:"space"`
	Errors []ScanError `json:"errors"`
}

type Cluster struct {
	Name          string `json:"name"`
	Quorate       *bool  `json:"quorate"`
	ExpectedVotes *int   `json:"expectedVotes"`
	TotalVotes    *int   `json:"totalVotes"`
	Quorum        *int   `json:"quorum"`
	QDevice       *bool  `json:"qdevice"`
}

type Node struct {
	Name   string  `json:"name"`
	NodeID *int    `json:"nodeid"`
	Online *bool   `json:"online"`
	Local  bool    `json:"local"`
	Votes  *int    `json:"votes"`
	MaxMem *int64  `json:"maxmem"`
	Mem    *int64  `json:"mem"`
	LRM    *string `json:"lrm"`
	// MaxCPU (0.305.3, pm.pve-capacity-beyond-memory): the node's CPUs, from /cluster/resources.
	MaxCPU *int `json:"maxcpu"`
}

type HA struct {
	Quorum    *string      `json:"quorum"`
	Master    *string      `json:"master"`
	Resources []HAResource `json:"resources"`
}

type HAResource struct {
	SID   string `json:"sid"`
	Node  string `json:"node"`
	State string `json:"state"`
}

type Ceph struct {
	Health         *string  `json:"health"`
	Checks         []string `json:"checks"`
	PGsTotal       *int     `json:"pgsTotal"`
	PGsActiveClean *int     `json:"pgsActiveClean"`
}

type Guest struct {
	Kind     string  `json:"kind"`
	VMID     int     `json:"vmid"`
	Name     string  `json:"name"`
	Node     string  `json:"node"`
	Status   string  `json:"status"`
	Template bool    `json:"template"`
	Lock     *string `json:"lock"`
	HAState  *string `json:"haState"`
	MaxMem   *int64  `json:"maxmem"`
	// MaxCPU (0.305.3): the guest's vCPUs, from /cluster/resources.
	MaxCPU *int         `json:"maxcpu"`
	Detail *GuestDetail `json:"detail"`
}

// GuestDetail is read only for guests on the discovering node, from their
// configuration. UUID and CTime are a VM's own (smbios1 uuid, meta ctime):
// a VM recreated under an old VMID has new ones. A container has neither;
// its identity is its fingerprint, read inside it by Method B (ct.go).
type GuestDetail struct {
	Unprivileged *bool    `json:"unprivileged"`
	OSType       *string  `json:"ostype"`
	UUID         *string  `json:"uuid"`
	CTime        *int64   `json:"ctime"`
	HWAddrs      []string `json:"hwaddrs"`
	// Storages and PathVolumes (0.305.2, space.go): the storages the guest's volumes are on, and how many are a
	// host path (a bind mount or a passed-through disk).
	Storages    []string `json:"storages"`
	PathVolumes int      `json:"pathVolumes"`
}

type Tasks struct {
	Migrations []TaskRef `json:"migrations"`
	Backups    []TaskRef `json:"backups"`
}

type TaskRef struct {
	Node string  `json:"node"`
	Type string  `json:"type"`
	ID   *string `json:"id"`
}

type ScanError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Options are what the discovering worker knows about itself.
type Options struct {
	EndpointID string
	Identity   string
	Now        func() time.Time
}

func ptr[T any](v T) *T { return &v }

func errf(d *Discovery, code, msg string) {
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	d.Errors = append(d.Errors, ScanError{Code: code, Message: msg})
}

func run(ctx context.Context, r linuxpkg.Runner, c linuxpkg.Cmd, err error) ([]byte, string) {
	if err != nil {
		return nil, err.Error()
	}
	res := r.Run(ctx, c)
	if res.Err != nil {
		return nil, res.Err.Error()
	}
	if res.Exit != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = "exit " + strconv.Itoa(res.Exit)
		}
		return nil, msg
	}
	return res.Stdout, ""
}

// jbool reads Proxmox's 0/1 booleans (and true/false).
func jbool(v any) *bool {
	switch x := v.(type) {
	case bool:
		return &x
	case float64:
		b := x != 0
		return &b
	case string:
		if x == "1" || x == "true" {
			return ptr(true)
		}
		if x == "0" || x == "false" {
			return ptr(false)
		}
	}
	return nil
}

func jint(v any) *int64 {
	switch x := v.(type) {
	case float64:
		n := int64(x)
		return &n
	case string:
		if n, err := strconv.ParseInt(x, 10, 64); err == nil {
			return &n
		}
	}
	return nil
}

// jsmall reads a small non-negative count or id (a VMID, node id, PID or CPU
// count): parsed at 32 bits and bounded, so converting it to int never
// truncates on any platform (0.305.4, CodeQL go/incorrect-integer-conversion).
func jsmall(v any) *int {
	switch x := v.(type) {
	case float64:
		if x < 0 || x > math.MaxInt32 || x != math.Trunc(x) {
			return nil
		}
		n := int(x)
		return &n
	case string:
		if n, err := strconv.ParseInt(x, 10, 32); err == nil && n >= 0 {
			m := int(n)
			return &m
		}
	}
	return nil
}

func jstr(v any) string { s, _ := v.(string); return s }

var safeText = regexp.MustCompile(`^[\x20-\x7e]{0,128}$`)

func clean(s string) string {
	s = strings.TrimSpace(s)
	if !safeText.MatchString(s) {
		return ""
	}
	return s
}

// Host is the node the library runs on: its files, the runner for this
// package's tools (ExecRunner on a real node) and the runner for the
// package library's own (linuxpkg.ExecRunner: pveversion, systemctl,
// shutdown). Tests pass one recorded-fixture runner for both.
type Host struct {
	Sys    linuxpkg.System
	Run    linuxpkg.Runner
	PkgRun linuxpkg.Runner
	Sleep  func(time.Duration)
	Now    func() time.Time
	// Poll, EvacWait and CephWait bound the waits of the maintenance steps
	// (15 seconds, 40 minutes and 30 minutes by default).
	Poll     time.Duration
	EvacWait time.Duration
	CephWait time.Duration
}

func (h Host) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Discover reads this node, its cluster and its guests. It changes nothing.
func Discover(ctx context.Context, h Host, o Options) Discovery {
	s, r := h.Sys, h.Run
	now := h.now
	if o.Now != nil {
		now = o.Now
	}
	d := Discovery{Schema: DiscoverySchema, EndpointID: o.EndpointID, Identity: o.Identity, DiscoveredAt: now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Nodes: []Node{}, Guests: []Guest{}, Errors: []ScanError{}}
	if !HasTool(s, ToolPvesh) {
		errf(&d, "not_proxmox", "pvesh is not on this computer: it is not a Proxmox VE node")
		return d
	}
	if pi := linuxpkg.DetectProxmox(ctx, s, h.PkgRun); pi != nil && pi.PveVersion != "" {
		d.PveVersion = ptr(pi.PveVersion)
	}
	// 1. Cluster membership and the local node.
	c, err := pveshGet(s, "/cluster/status")
	out, msg := run(ctx, r, c, err)
	var status []map[string]any
	if msg != "" || json.Unmarshal(out, &status) != nil {
		errf(&d, "cluster_status_unreadable", "pvesh get /cluster/status: "+msg)
		return d
	}
	ips := map[string]string{}
	for _, e := range status {
		switch jstr(e["type"]) {
		case "cluster":
			name := clean(jstr(e["name"]))
			if ValidNode(name) {
				d.Cluster = &Cluster{Name: name, Quorate: jbool(e["quorate"])}
			}
		case "node":
			name := jstr(e["name"])
			if !ValidNode(name) || len(d.Nodes) >= MaxNodes {
				continue
			}
			n := Node{Name: name, Online: jbool(e["online"])}
			if id := jsmall(e["nodeid"]); id != nil {
				n.NodeID = ptr(*id)
			}
			if l := jbool(e["local"]); l != nil && *l {
				n.Local = true
				d.Node = name
			}
			if ip := jstr(e["ip"]); ip != "" {
				ips[ip] = name
			}
			d.Nodes = append(d.Nodes, n)
		}
	}
	if d.Node == "" {
		errf(&d, "local_node_unknown", "/cluster/status names no local node")
		return d
	}
	// 2. Votes and the QDevice (pvecm status), only in a cluster.
	if d.Cluster != nil {
		readVotes(ctx, s, r, &d, ips)
	}
	// 3. Node memory.
	if c, err := pveshGet(s, "/cluster/resources", "--type", "node"); true {
		out, msg := run(ctx, r, c, err)
		var rs []map[string]any
		if msg != "" || json.Unmarshal(out, &rs) != nil {
			errf(&d, "node_resources_unreadable", "pvesh get /cluster/resources --type node: "+msg)
		} else {
			for _, x := range rs {
				for i := range d.Nodes {
					if d.Nodes[i].Name == jstr(x["node"]) {
						d.Nodes[i].MaxMem, d.Nodes[i].Mem = jint(x["maxmem"]), jint(x["mem"])
						if c := jsmall(x["maxcpu"]); c != nil && *c > 0 && *c <= 4096 {
							d.Nodes[i].MaxCPU = ptr(*c)
						}
					}
				}
			}
		}
	}
	// 4. HA.
	readHA(ctx, s, r, &d)
	// 5. Ceph, where this cluster has it configured.
	readCeph(ctx, s, r, &d)
	// 6. Guests, cluster-wide; configuration only for this node's own.
	excluded := map[string][]string{}
	readGuests(ctx, s, r, &d, excluded)
	// 7. Running migrations and backups.
	readTasks(ctx, s, r, &d)
	// 8. Backup and snapshot evidence (0.276, §281), only when the guests are known.
	if d.Guests != nil {
		readBackups(ctx, s, r, &d, now(), excluded)
	}
	// 9. Storage space (0.305.2, space.go): for a snapshot's space check and a rolling maintenance's local storage.
	var errs []ScanError
	d.Space, errs = ReadSpace(ctx, s, r, d.Node, now())
	d.Errors = append(d.Errors, errs...)
	return d
}

var (
	voteLine   = regexp.MustCompile(`^(Expected votes|Total votes|Quorum|Quorate|Flags):\s+(.*)$`)
	memberLine = regexp.MustCompile(`^0x[0-9a-fA-F]+\s+([0-9]+)\s+(?:[A-Z,]+\s+)?(\S+)`)
)

func readVotes(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery, ips map[string]string) {
	c, err := command(s, ToolPvecm, time.Minute, "status")
	out, msg := run(ctx, r, c, err)
	if msg != "" {
		errf(d, "votes_unreadable", "pvecm status: "+msg)
		return
	}
	member := false
	quorate, qdev := (*bool)(nil), false
	flagsSeen := false
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if m := voteLine.FindStringSubmatch(l); m != nil {
			v := strings.TrimSpace(m[2])
			n, nerr := strconv.Atoi(strings.Fields(v + " x")[0])
			switch m[1] {
			case "Expected votes":
				if nerr == nil {
					d.Cluster.ExpectedVotes = ptr(n)
				}
			case "Total votes":
				if nerr == nil {
					d.Cluster.TotalVotes = ptr(n)
				}
			case "Quorum":
				if nerr == nil {
					d.Cluster.Quorum = ptr(n)
				}
			case "Quorate":
				quorate = ptr(strings.EqualFold(v, "Yes"))
			case "Flags":
				flagsSeen = true
				for _, f := range strings.Fields(v) {
					if f == "Qdevice" {
						qdev = true
					}
				}
			}
			continue
		}
		if strings.HasPrefix(l, "Membership information") {
			member = true
			continue
		}
		if member {
			if m := memberLine.FindStringSubmatch(l); m != nil {
				votes, _ := strconv.Atoi(m[1])
				if m[2] == "Qdevice" {
					qdev = true
					continue
				}
				if name, ok := ips[m[2]]; ok {
					for i := range d.Nodes {
						if d.Nodes[i].Name == name {
							d.Nodes[i].Votes = ptr(votes)
						}
					}
				}
			}
		}
	}
	// Two sources of quorum must agree; either missing or both disagreeing is unknown.
	if quorate == nil || d.Cluster.Quorate == nil || *quorate != *d.Cluster.Quorate {
		if quorate != nil && d.Cluster.Quorate != nil {
			errf(d, "quorum_disagrees", "pvecm status and /cluster/status disagree about quorum")
		}
		d.Cluster.Quorate = nil
	}
	if flagsSeen {
		d.Cluster.QDevice = ptr(qdev)
	}
}

var (
	haQuorum  = regexp.MustCompile(`^quorum (OK|.+)$`)
	haMaster  = regexp.MustCompile(`^master (\S+) \(`)
	haLRM     = regexp.MustCompile(`^lrm (\S+) \(([^,)]+)`)
	haService = regexp.MustCompile(`^service ((?:ct|vm):[1-9][0-9]{2,8}) \((\S+), ([a-z_]+)\)`)
)

func readHA(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery) {
	if !HasTool(s, ToolHaManager) {
		return
	}
	c, err := command(s, ToolHaManager, time.Minute, "status")
	out, msg := run(ctx, r, c, err)
	h := &HA{Resources: []HAResource{}}
	d.HA = h
	if msg != "" {
		errf(d, "ha_unreadable", "ha-manager status: "+msg)
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case haQuorum.MatchString(l):
			if haQuorum.FindStringSubmatch(l)[1] == "OK" {
				h.Quorum = ptr("ok")
			} else {
				h.Quorum = ptr("lost")
			}
		case haMaster.MatchString(l):
			if n := haMaster.FindStringSubmatch(l)[1]; ValidNode(n) {
				h.Master = ptr(n)
			}
		case haLRM.MatchString(l):
			m := haLRM.FindStringSubmatch(l)
			state := clean(m[2])
			for i := range d.Nodes {
				if d.Nodes[i].Name == m[1] {
					d.Nodes[i].LRM = ptr(state)
				}
			}
		case haService.MatchString(l):
			m := haService.FindStringSubmatch(l)
			if ValidNode(m[2]) && len(h.Resources) < MaxGuests {
				h.Resources = append(h.Resources, HAResource{SID: m[1], Node: m[2], State: m[3]})
			}
		}
	}
}

func readCeph(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery) {
	if _, err := s.Stat("/etc/pve/ceph.conf"); err != nil {
		return // no Ceph configured in this cluster
	}
	cp := &Ceph{Checks: []string{}}
	d.Ceph = cp
	c, err := command(s, ToolCeph, time.Minute, "status", "--format", "json")
	out, msg := run(ctx, r, c, err)
	var st struct {
		Health struct {
			Status string                     `json:"status"`
			Checks map[string]json.RawMessage `json:"checks"`
		} `json:"health"`
		PGMap struct {
			NumPGs     *int `json:"num_pgs"`
			PGsByState []struct {
				Name  string `json:"state_name"`
				Count int    `json:"count"`
			} `json:"pgs_by_state"`
		} `json:"pgmap"`
	}
	if msg != "" || json.Unmarshal(out, &st) != nil {
		errf(d, "ceph_unreadable", "ceph status: "+msg)
		return
	}
	switch st.Health.Status {
	case "HEALTH_OK", "HEALTH_WARN", "HEALTH_ERR":
		cp.Health = ptr(st.Health.Status)
	}
	for k := range st.Health.Checks {
		if len(cp.Checks) < MaxChecks && cephChkRE.MatchString(k) {
			cp.Checks = append(cp.Checks, k)
		}
	}
	sort.Strings(cp.Checks)
	cp.PGsTotal = st.PGMap.NumPGs
	clean := 0
	for _, p := range st.PGMap.PGsByState {
		if p.Name == "active+clean" {
			clean += p.Count
		}
	}
	if st.PGMap.NumPGs != nil {
		cp.PGsActiveClean = ptr(clean)
	}
}

var hwaddrRE = regexp.MustCompile(`hwaddr=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})`)
var uuidRE = regexp.MustCompile(`(?:^|,)uuid=([0-9a-fA-F-]{36})(?:,|$)`)
var ctimeRE = regexp.MustCompile(`(?:^|,)ctime=([0-9]{1,12})(?:,|$)`)
var (
	lockRE    = regexp.MustCompile(`^[a-z-]{1,32}$`)
	ostypeRE  = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	vmNICRE   = regexp.MustCompile(`^[a-z0-9]+=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})`)
	cephChkRE = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
)

func readGuests(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery, excluded map[string][]string) {
	c, err := pveshGet(s, "/cluster/resources", "--type", "vm")
	out, msg := run(ctx, r, c, err)
	var rs []map[string]any
	if msg != "" || json.Unmarshal(out, &rs) != nil {
		errf(d, "guests_unreadable", "pvesh get /cluster/resources --type vm: "+msg)
		d.Guests = nil
		return
	}
	detailed := 0
	for _, x := range rs {
		kind := jstr(x["type"])
		vmid := jsmall(x["vmid"])
		node := jstr(x["node"])
		if (kind != "qemu" && kind != "lxc") || vmid == nil || !ValidVMID(strconv.Itoa(*vmid)) || !ValidNode(node) || len(d.Guests) >= MaxGuests {
			continue
		}
		g := Guest{Kind: kind, VMID: *vmid, Name: clean(jstr(x["name"])), Node: node, Status: clean(jstr(x["status"])), MaxMem: jint(x["maxmem"])}
		if c := jsmall(x["maxcpu"]); c != nil && *c > 0 && *c <= 4096 {
			g.MaxCPU = ptr(*c)
		}
		if t := jbool(x["template"]); t != nil {
			g.Template = *t
		}
		if l := jstr(x["lock"]); lockRE.MatchString(l) {
			g.Lock = ptr(l)
		}
		if h := jstr(x["hastate"]); lockRE.MatchString(h) {
			g.HAState = ptr(h)
		}
		if node == d.Node && detailed < MaxLocalDetail {
			detailed++
			var ex []string
			g.Detail, ex = readDetail(ctx, s, r, d, &g)
			if ex != nil {
				excluded[g.Kind+":"+itoa(g.VMID)] = ex
			}
		}
		d.Guests = append(d.Guests, g)
	}
	sort.Slice(d.Guests, func(i, j int) bool { return d.Guests[i].VMID < d.Guests[j].VMID })
}

func readDetail(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery, g *Guest) (*GuestDetail, []string) {
	c, err := pveshGet(s, "/nodes/"+g.Node+"/"+g.Kind+"/"+itoa(g.VMID)+"/config")
	out, msg := run(ctx, r, c, err)
	var cf map[string]any
	if msg != "" || json.Unmarshal(out, &cf) != nil {
		errf(d, "guest_config_unreadable", g.Kind+" "+itoa(g.VMID)+": "+msg)
		return nil, nil
	}
	gd := &GuestDetail{HWAddrs: []string{}}
	if g.Kind == "lxc" {
		gd.Unprivileged = jbool(cf["unprivileged"])
		if gd.Unprivileged == nil {
			gd.Unprivileged = ptr(false) // Proxmox's default: a container is privileged unless the key says otherwise
		}
	}
	if os := jstr(cf["ostype"]); ostypeRE.MatchString(os) {
		gd.OSType = ptr(os)
	}
	if m := uuidRE.FindStringSubmatch(jstr(cf["smbios1"])); m != nil {
		gd.UUID = ptr(strings.ToLower(m[1]))
	}
	if m := ctimeRE.FindStringSubmatch(jstr(cf["meta"])); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		gd.CTime = &n
	}
	if l := jstr(cf["lock"]); lockRE.MatchString(l) && g.Lock == nil {
		g.Lock = ptr(l)
	}
	keys := make([]string, 0, len(cf))
	for k := range cf {
		if strings.HasPrefix(k, "net") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if m := hwaddrRE.FindStringSubmatch(jstr(cf[k])); m != nil && len(gd.HWAddrs) < 16 {
			gd.HWAddrs = append(gd.HWAddrs, strings.ToLower(m[1]))
		}
		// A VM's NIC is "virtio=BC:24:...,bridge=..."
		if m := vmNICRE.FindStringSubmatch(jstr(cf[k])); m != nil && g.Kind == "qemu" && len(gd.HWAddrs) < 16 {
			gd.HWAddrs = append(gd.HWAddrs, strings.ToLower(m[1]))
		}
	}
	gd.Storages, gd.PathVolumes = guestVolumes(cf)
	return gd, excludedVolumes(cf)
}

func readTasks(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery) {
	c, err := pveshGet(s, "/cluster/tasks")
	out, msg := run(ctx, r, c, err)
	var ts []map[string]any
	if msg != "" || json.Unmarshal(out, &ts) != nil {
		errf(d, "tasks_unreadable", "pvesh get /cluster/tasks: "+msg)
		return
	}
	t := &Tasks{Migrations: []TaskRef{}, Backups: []TaskRef{}}
	for _, x := range ts {
		// A running task has no end time and no status yet.
		if _, done := x["endtime"]; done {
			continue
		}
		if _, done := x["status"]; done {
			continue
		}
		node := jstr(x["node"])
		if !ValidNode(node) {
			continue
		}
		ref := TaskRef{Node: node, Type: jstr(x["type"])}
		if id := jstr(x["id"]); ValidVMID(id) {
			ref.ID = ptr(id)
		}
		switch ref.Type {
		case "qmigrate", "vzmigrate", "hamigrate":
			if len(t.Migrations) < 200 {
				t.Migrations = append(t.Migrations, ref)
			}
		case "vzdump":
			if len(t.Backups) < 200 {
				t.Backups = append(t.Backups, ref)
			}
		}
	}
	d.Tasks = t
}

// NodeOf returns the named node of the discovery, or nil.
func (d *Discovery) NodeOf(name string) *Node {
	for i := range d.Nodes {
		if d.Nodes[i].Name == name {
			return &d.Nodes[i]
		}
	}
	return nil
}

// HAManaged reports whether a guest is an HA resource, and its HA state.
func (d *Discovery) HAManaged(kind string, vmid int) (string, bool) {
	if d.HA == nil {
		return "", false
	}
	pre := "vm:"
	if kind == "lxc" {
		pre = "ct:"
	}
	for _, r := range d.HA.Resources {
		if r.SID == pre+itoa(vmid) {
			return r.State, true
		}
	}
	return "", false
}
