package pve

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Storage space (0.305.2, pm.pve-snapshot-space-check; 0.305.3,
// pm.pve-capacity-beyond-memory): what this node can read about the space
// of the storages its guests live on, as part of its signed discovery, with
// the same fixed `pvesh get` argv as the rest of it (checkArgv):
//
//	/nodes/<node>/storage        each storage this node sees: type, shared, active, avail and total bytes
//	/storage                     the cluster's storage configuration: an LVM-thin storage's volume group and thin pool
//	/nodes/<node>/disks/lvmthin  this node's LVM thin pools: data and metadata, size and used
//
// and, for this node's own guests, the storages their volumes are on (from
// the configuration readDetail already reads). A snapshot fills the
// storage it is taken on, and an LVM thin pool that runs out of data or
// metadata space stops every guest on it; so a snapshot is refused when any
// of the guest's storages, or its thin pool's data or metadata, would have
// less than SnapshotMinFreePercent free, and when any of it is not known.
// A guest with a volume on a storage this node does not share with the
// others (or on a host path) cannot move in a rolling maintenance.

// SnapshotMinFreePercent: a snapshot needs at least this much free on each
// of the guest's storages and thin pools (the owner's 15%, 2026-12-28).
const SnapshotMinFreePercent = 15

// MaxSpaceStorages bounds the storages one discovery reads.
const MaxSpaceStorages = 64

// Space is the discovery's space field. Null when it could not be read.
type Space struct {
	ReadAt   string         `json:"readAt"`
	Storages []StorageSpace `json:"storages"`
	// Complete: the storage list, the storage configuration and the thin pools were all read.
	Complete bool `json:"complete"`
}

// StorageSpace is one storage this node sees.
type StorageSpace struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Shared     *bool  `json:"shared"`
	Active     *bool  `json:"active"`
	AvailBytes *int64 `json:"availBytes"`
	TotalBytes *int64 `json:"totalBytes"`
	// Thin: an LVM-thin storage's pool; null for any other type, or when it could not be read.
	Thin *ThinPool `json:"thin"`
}

// ThinPool is an LVM thin pool's data and metadata, in bytes.
type ThinPool struct {
	DataSize *int64 `json:"dataSize"`
	DataUsed *int64 `json:"dataUsed"`
	MetaSize *int64 `json:"metaSize"`
	MetaUsed *int64 `json:"metaUsed"`
}

var (
	diskKeyRE = regexp.MustCompile(`^(rootfs|mp[0-9]{1,3}|scsi[0-9]{1,2}|virtio[0-9]{1,2}|sata[0-9]|ide[0-9]|efidisk0|tpmstate0)$`)
	cdromRE   = regexp.MustCompile(`(?:^|,)media=cdrom(?:,|$)`)
	lvNameRE  = regexp.MustCompile(`^[A-Za-z0-9+_.-]{1,128}$`)
)

// guestVolumes reads a guest's configuration for the storages its volumes
// are on (sorted, once each) and how many volumes are a host path (a bind
// mount or a passed-through disk). A CD-ROM and "none" hold nothing.
// A volume whose storage is not a storage id is counted as a path: unknown.
func guestVolumes(cf map[string]any) ([]string, int) {
	seen := map[string]bool{}
	paths := 0
	for k, v := range cf {
		if !diskKeyRE.MatchString(k) {
			continue
		}
		spec := jstr(v)
		if spec == "" || cdromRE.MatchString(spec) {
			continue
		}
		vol := spec
		if i := strings.IndexByte(vol, ','); i >= 0 {
			vol = vol[:i]
		}
		if vol == "none" || strings.HasPrefix(vol, "file=none") {
			continue
		}
		st, _, ok := strings.Cut(vol, ":")
		if !ok || !ValidStorage(st) {
			paths++
			continue
		}
		seen[st] = true
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > 16 {
		out = out[:16]
	}
	return out, paths
}

func jint64(v any) *int64 {
	if n := jint(v); n != nil {
		return n
	}
	// pvesh prints some sizes as strings.
	if s, ok := v.(string); ok {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return &n
		}
	}
	return nil
}

// ReadSpace reads this node's storages, the cluster's storage configuration
// and this node's thin pools.
func ReadSpace(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, node string, now time.Time) (*Space, []ScanError) {
	var errs []ScanError
	sp := &Space{ReadAt: now.UTC().Format("2006-01-02T15:04:05.000Z"), Storages: []StorageSpace{}, Complete: true}
	c, err := pveshGet(s, "/nodes/"+node+"/storage")
	out, msg := run(ctx, r, c, err)
	var sts []map[string]any
	if msg != "" || json.Unmarshal(out, &sts) != nil {
		return nil, []ScanError{{Code: "storages_unreadable", Message: clip("pvesh get /nodes/" + node + "/storage: " + msg)}}
	}
	// The configuration: which volume group and thin pool an LVM-thin storage is.
	pools := map[string][2]string{}
	c, err = pveshGet(s, "/storage")
	out, msg = run(ctx, r, c, err)
	var cfg []map[string]any
	if msg != "" || json.Unmarshal(out, &cfg) != nil {
		errs = append(errs, ScanError{Code: "storage_config_unreadable", Message: clip("pvesh get /storage: " + msg)})
		sp.Complete = false
	}
	for _, x := range cfg {
		if jstr(x["type"]) == "lvmthin" && ValidStorage(jstr(x["storage"])) && lvNameRE.MatchString(jstr(x["vgname"])) && lvNameRE.MatchString(jstr(x["thinpool"])) {
			pools[jstr(x["storage"])] = [2]string{jstr(x["vgname"]), jstr(x["thinpool"])}
		}
	}
	// This node's thin pools.
	thin := map[[2]string]*ThinPool{}
	c, err = pveshGet(s, "/nodes/"+node+"/disks/lvmthin")
	out, msg = run(ctx, r, c, err)
	var lvs []map[string]any
	if msg != "" || json.Unmarshal(out, &lvs) != nil {
		errs = append(errs, ScanError{Code: "thin_pools_unreadable", Message: clip("pvesh get /nodes/" + node + "/disks/lvmthin: " + msg)})
		sp.Complete = false
	}
	for _, x := range lvs {
		thin[[2]string{jstr(x["vg"]), jstr(x["lv"])}] = &ThinPool{DataSize: nonneg(jint64(x["lv_size"])), DataUsed: nonneg(jint64(x["used"])), MetaSize: nonneg(jint64(x["metadata_size"])), MetaUsed: nonneg(jint64(x["metadata_used"]))}
	}
	sort.Slice(sts, func(i, j int) bool { return jstr(sts[i]["storage"]) < jstr(sts[j]["storage"]) })
	for _, st := range sts {
		id := jstr(st["storage"])
		if !ValidStorage(id) {
			continue
		}
		if len(sp.Storages) >= MaxSpaceStorages {
			sp.Complete = false
			errs = append(errs, ScanError{Code: "storages_too_many", Message: "more than " + itoa(MaxSpaceStorages) + " storages: the rest were not read"})
			break
		}
		ss := StorageSpace{ID: id, Shared: jbool(st["shared"]), Active: jbool(st["active"]), AvailBytes: nonneg(jint(st["avail"])), TotalBytes: nonneg(jint(st["total"]))}
		if t := jstr(st["type"]); typeRE.MatchString(t) {
			ss.Type = t
		}
		if ss.Type == "lvmthin" {
			if p, ok := pools[id]; ok {
				ss.Thin = thin[p]
			}
		}
		sp.Storages = append(sp.Storages, ss)
	}
	return sp, errs
}

// storageOf finds a storage in the space read.
func (sp *Space) storageOf(id string) *StorageSpace {
	if sp == nil {
		return nil
	}
	for i := range sp.Storages {
		if sp.Storages[i].ID == id {
			return &sp.Storages[i]
		}
	}
	return nil
}

// freeBelow: whether free is under SnapshotMinFreePercent of size; ok false when either is not known.
func freeBelow(free, size *int64) (low, ok bool) {
	if free == nil || size == nil || *size <= 0 || *free < 0 {
		return false, false
	}
	return *free*100 < int64(SnapshotMinFreePercent)**size, true
}

// SnapshotSpaceRefusal is why a snapshot of a guest whose volumes are on
// storages (and paths host paths) cannot be taken on this space, or nil.
// Unknown refuses: a storage not read, inactive, without a size, or an
// LVM-thin one whose pool's data or metadata was not read.
func SnapshotSpaceRefusal(sp *Space, storages []string, paths int, label string) *Refusal {
	if sp == nil {
		return &Refusal{"snapshot_space_unknown", "the storage space of " + label + " could not be read"}
	}
	if paths > 0 {
		return &Refusal{"snapshot_space_unknown", label + " has a volume on a host path, whose space is not known"}
	}
	if len(storages) == 0 {
		return &Refusal{"snapshot_space_unknown", "the storages of " + label + " are not known"}
	}
	min := itoa(SnapshotMinFreePercent) + "%"
	for _, id := range storages {
		st := sp.storageOf(id)
		if st == nil || st.Active == nil || !*st.Active {
			return &Refusal{"snapshot_space_unknown", "storage " + id + " of " + label + " was not read, or is not active"}
		}
		var free *int64
		if st.AvailBytes != nil {
			free = st.AvailBytes
		}
		low, ok := freeBelow(free, st.TotalBytes)
		if !ok {
			return &Refusal{"snapshot_space_unknown", "the free space of storage " + id + " is not known"}
		}
		if low {
			return &Refusal{"snapshot_space_low", "storage " + id + " of " + label + " has under " + min + " free"}
		}
		if st.Type == "lvmthin" {
			t := st.Thin
			if t == nil || t.DataSize == nil || t.DataUsed == nil || t.MetaSize == nil || t.MetaUsed == nil {
				return &Refusal{"snapshot_space_unknown", "the thin pool of storage " + id + " (data and metadata) was not read"}
			}
			df, mf := *t.DataSize-*t.DataUsed, *t.MetaSize-*t.MetaUsed
			if low, ok := freeBelow(&df, t.DataSize); !ok || low {
				return &Refusal{"snapshot_space_low", "the thin pool of storage " + id + " has under " + min + " of its data space free"}
			}
			if low, ok := freeBelow(&mf, t.MetaSize); !ok || low {
				return &Refusal{"snapshot_space_low", "the thin pool of storage " + id + " has under " + min + " of its metadata space free"}
			}
		}
	}
	return nil
}

// LocalStorage reports whether a guest cannot move to another node because
// a volume is on a storage this node does not share (or on a host path),
// and known false when its storages are all read and shared. A guest whose
// storages, or one of whose storages, are not known is unknown (ok false).
func LocalStorage(sp *Space, storages []string, paths int) (local, ok bool) {
	if paths > 0 {
		return true, true
	}
	if sp == nil {
		return false, false
	}
	for _, id := range storages {
		st := sp.storageOf(id)
		if st == nil || st.Shared == nil {
			return false, false
		}
		if !*st.Shared {
			return true, true
		}
	}
	return false, true
}
