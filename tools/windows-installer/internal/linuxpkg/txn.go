package linuxpkg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The rem0te-linux-txn/1 transaction manifest: what a simulation resolved,
// in canonical JSON (keys sorted, arrays in a fixed order, no insignificant
// space), with manifestSha256 over that form without the field. A plan
// carries the hash and the ops; before installing, the worker re-simulates
// and refuses with transaction_changed when SameTransaction says no.

const TxnSchema = "rem0te-linux-txn/1"

type TxnRepo struct {
	ID     string `json:"id"`
	Origin string `json:"origin"`
	Signed bool   `json:"signed"`
}

type TxnOp struct {
	Op   string  `json:"op"` // upgrade, install
	Name string  `json:"name"`
	Arch string  `json:"arch"`
	From *string `json:"from"`
	To   string  `json:"to"`
}

type TxnOS struct {
	ID        string `json:"id"`
	VersionID string `json:"versionId"`
}

type Manifest struct {
	Schema         string    `json:"schema"`
	EndpointID     string    `json:"endpointId"`
	Identity       string    `json:"identity"`
	PM             PMKind    `json:"pm"`
	OS             TxnOS     `json:"os"`
	Arch           string    `json:"arch"`
	Repos          []TxnRepo `json:"repos"`
	Ops            []TxnOp   `json:"ops"`
	Removals       []string  `json:"removals"`
	Kernel         bool      `json:"kernel"`
	DownloadOnly   bool      `json:"downloadOnly"`
	SimulatedAt    string    `json:"simulatedAt"`
	ManifestSha256 string    `json:"manifestSha256,omitempty"`
}

// ManifestMeta is what the worker knows that a simulation does not.
type ManifestMeta struct {
	EndpointID   string
	Identity     string
	PM           PMKind
	OS           OSInfo
	Arch         string
	DownloadOnly bool
	SimulatedAt  string
}

// NewManifest builds the manifest of a simulation that removes nothing. The
// repositories are the ones its operations come from, looked up in repos
// (an operation from a repository the list does not know is recorded as
// unsigned with no origin: never assumed signed).
func NewManifest(m ManifestMeta, sim Simulation, repos []TxnRepo) (Manifest, error) {
	if len(sim.Removals) > 0 {
		return Manifest{}, &SimError{Code: ErrSimulationRemoves, Message: "a manifest cannot carry removals", Removals: sim.Removals}
	}
	byID := map[string]TxnRepo{}
	for _, r := range repos {
		byID[r.ID] = r
	}
	used := map[string]TxnRepo{}
	out := Manifest{
		Schema: TxnSchema, EndpointID: m.EndpointID, Identity: m.Identity, PM: m.PM,
		OS: TxnOS{ID: m.OS.ID, VersionID: m.OS.VersionID}, Arch: m.Arch,
		Removals: []string{}, DownloadOnly: m.DownloadOnly, SimulatedAt: m.SimulatedAt,
	}
	for _, o := range sim.Ops {
		out.Ops = append(out.Ops, TxnOp{Op: o.Op, Name: o.Name, Arch: o.Arch, From: o.From, To: o.To})
		if IsKernelPackage(m.PM, o.Name) {
			out.Kernel = true
		}
		if o.Repo == "" {
			continue
		}
		if r, ok := byID[o.Repo]; ok {
			used[o.Repo] = r
		} else {
			used[o.Repo] = TxnRepo{ID: o.Repo, Origin: "", Signed: false}
		}
	}
	for _, r := range used {
		out.Repos = append(out.Repos, r)
	}
	out.normalize()
	sum, err := out.Hash()
	if err != nil {
		return Manifest{}, err
	}
	out.ManifestSha256 = sum
	return out, nil
}

func (m *Manifest) normalize() {
	if m.Ops == nil {
		m.Ops = []TxnOp{}
	}
	if m.Repos == nil {
		m.Repos = []TxnRepo{}
	}
	if m.Removals == nil {
		m.Removals = []string{}
	}
	sort.Slice(m.Ops, func(i, j int) bool {
		a, b := m.Ops[i], m.Ops[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.To < b.To
	})
	sort.Slice(m.Repos, func(i, j int) bool { return m.Repos[i].ID < m.Repos[j].ID })
	sort.Strings(m.Removals)
}

// Canonical is the manifest's canonical JSON without manifestSha256.
func (m Manifest) Canonical() ([]byte, error) {
	c := m
	c.ManifestSha256 = ""
	c.Ops = append([]TxnOp(nil), m.Ops...)
	c.Repos = append([]TxnRepo(nil), m.Repos...)
	c.Removals = append([]string(nil), m.Removals...)
	c.normalize()
	return CanonicalJSON(c)
}

// Hash is the lowercase hex SHA-256 of Canonical.
func (m Manifest) Hash() (string, error) {
	b, err := m.Canonical()
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// Verify checks the schema, that nothing is removed, and that
// manifestSha256 is the hash of the rest.
func (m Manifest) Verify() error {
	if m.Schema != TxnSchema {
		return fmt.Errorf("manifest schema %q", m.Schema)
	}
	if len(m.Removals) > 0 {
		return &SimError{Code: ErrSimulationRemoves, Message: "manifest carries removals", Removals: m.Removals}
	}
	h, err := m.Hash()
	if err != nil {
		return err
	}
	if m.ManifestSha256 != h {
		return errors.New("manifestSha256 does not match the manifest")
	}
	return nil
}

// CanonicalJSON encodes v with object keys sorted at every level, no
// insignificant whitespace and no HTML escaping.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// SameTransaction compares an approved manifest with a fresh simulation's.
// The time of simulation and the hash are not compared; everything that
// decides what gets installed is: the target, the package manager, the
// operating system, the architecture, every operation and version, the
// repositories and their signing, removals, the kernel flag and whether it
// is download-only. The differences come back in words, for the refusal.
func SameTransaction(approved, fresh Manifest) (bool, []string) {
	d := DiffManifests(approved, fresh)
	return len(d) == 0, d
}

// DiffManifests lists what differs between two manifests.
func DiffManifests(a, b Manifest) []string {
	var d []string
	field := func(name, x, y string) {
		if x != y {
			d = append(d, fmt.Sprintf("%s: %q -> %q", name, x, y))
		}
	}
	field("endpointId", a.EndpointID, b.EndpointID)
	field("identity", a.Identity, b.Identity)
	field("pm", string(a.PM), string(b.PM))
	field("os.id", a.OS.ID, b.OS.ID)
	field("os.versionId", a.OS.VersionID, b.OS.VersionID)
	field("arch", a.Arch, b.Arch)
	if a.Kernel != b.Kernel {
		d = append(d, fmt.Sprintf("kernel: %v -> %v", a.Kernel, b.Kernel))
	}
	if a.DownloadOnly != b.DownloadOnly {
		d = append(d, fmt.Sprintf("downloadOnly: %v -> %v", a.DownloadOnly, b.DownloadOnly))
	}
	opKey := func(o TxnOp) string { return o.Name + "." + o.Arch }
	opStr := func(o TxnOp) string {
		from := "none"
		if o.From != nil {
			from = *o.From
		}
		return fmt.Sprintf("%s %s %s -> %s", o.Op, opKey(o), from, o.To)
	}
	am, bm := map[string]TxnOp{}, map[string]TxnOp{}
	for _, o := range a.Ops {
		am[opKey(o)] = o
	}
	for _, o := range b.Ops {
		bm[opKey(o)] = o
	}
	keys := map[string]bool{}
	for k := range am {
		keys[k] = true
	}
	for k := range bm {
		keys[k] = true
	}
	ks := make([]string, 0, len(keys))
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		x, inA := am[k]
		y, inB := bm[k]
		switch {
		case !inB:
			d = append(d, "op removed: "+opStr(x))
		case !inA:
			d = append(d, "op added: "+opStr(y))
		case opStr(x) != opStr(y):
			d = append(d, "op changed: "+opStr(x)+" => "+opStr(y))
		}
	}
	ar, br := map[string]TxnRepo{}, map[string]TxnRepo{}
	for _, r := range a.Repos {
		ar[r.ID] = r
	}
	for _, r := range b.Repos {
		br[r.ID] = r
	}
	rk := map[string]bool{}
	for k := range ar {
		rk[k] = true
	}
	for k := range br {
		rk[k] = true
	}
	rks := make([]string, 0, len(rk))
	for k := range rk {
		rks = append(rks, k)
	}
	sort.Strings(rks)
	for _, k := range rks {
		x, inA := ar[k]
		y, inB := br[k]
		switch {
		case !inB:
			d = append(d, "repo removed: "+k)
		case !inA:
			d = append(d, "repo added: "+k)
		case x != y:
			d = append(d, fmt.Sprintf("repo changed: %s origin %q signed %v -> origin %q signed %v", k, x.Origin, x.Signed, y.Origin, y.Signed))
		}
	}
	ra, rb := strings.Join(sorted(a.Removals), ","), strings.Join(sorted(b.Removals), ",")
	if ra != rb {
		d = append(d, fmt.Sprintf("removals: [%s] -> [%s]", ra, rb))
	}
	return d
}

func sorted(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

// OpsFromManifest turns a manifest's ops back into the argv builders' input.
func OpsFromManifest(m Manifest) []TxnOp { return append([]TxnOp(nil), m.Ops...) }
