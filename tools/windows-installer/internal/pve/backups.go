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

// Backup evidence (0.276, §281, pve.backup-evidence): what this node can
// read about its cluster's backups and snapshots, as part of its signed
// discovery. It reads, with the same fixed `pvesh get` argv as the rest of
// the discovery (checkArgv), and changes nothing:
//
//	/nodes/<node>/storage                      the storages this node sees (type, shared, active, space)
//	/nodes/<node>/storage/<id>/content         each enabled storage that holds backups: every backup archive
//	                                           (vzdump) or snapshot (Proxmox Backup Server) with its time and,
//	                                           on PBS, its verification state
//	/cluster/backup-info/not-backed-up         the guests no backup job covers
//	/nodes/<node>/(lxc|qemu)/<vmid>/snapshot   each of this node's guests' snapshots
//
// Three different things are kept apart and never stand in for one another:
// a snapshot (on the guest's own storage, gone with it), a successful backup
// (an archive that exists on a backup storage; vzdump removes the archive of
// a failed run) and a verified backup (Proxmox Backup Server's verification
// of the archive's chunks). None of them proves the guest can be restored:
// only a restore does, and Rem0te never restores.
//
// Unknown is never "backed up": a storage whose content could not be read
// makes the evidence incomplete, and a guest with no archive found is then
// unknown, not missing (the portal's backupState). A backup time in the
// future is not believed.

// MaxBackupStorages is the most backup storages one discovery reads.
const MaxBackupStorages = 16

// Backups is the discovery's backups field.
type Backups struct {
	ReadAt   string          `json:"readAt"`
	Storages []BackupStorage `json:"storages"`
	// Complete: the storage list and every enabled backup storage's content were read.
	Complete bool          `json:"complete"`
	Guests   []GuestBackup `json:"guests"`
	// NotCovered: the VMIDs no backup job covers; null when it could not be read.
	NotCovered []int `json:"notCovered"`
}

// BackupStorage is one storage this node sees that may hold backups.
type BackupStorage struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Shared     *bool  `json:"shared"`
	Active     *bool  `json:"active"`
	AvailBytes *int64 `json:"availBytes"`
	TotalBytes *int64 `json:"totalBytes"`
	// Read: its content was read.
	Read bool `json:"read"`
}

// GuestBackup is one guest's evidence. Null is unknown or not read.
type GuestBackup struct {
	Kind              string  `json:"kind"`
	VMID              int     `json:"vmid"`
	Backups           int     `json:"backups"`
	LastBackupAt      *string `json:"lastBackupAt"`
	LastBackupStorage *string `json:"lastBackupStorage"`
	// LastVerification: the newest backup's PBS verification state, "ok" or "failed"; null when none was recorded.
	LastVerification *string `json:"lastVerification"`
	// LastVerifiedAt: the newest backup PBS verified "ok".
	LastVerifiedAt *string `json:"lastVerifiedAt"`
	// Snapshots and LastSnapshotAt are read only for guests on this node; null elsewhere.
	Snapshots      *int    `json:"snapshots"`
	LastSnapshotAt *string `json:"lastSnapshotAt"`
	// ExcludedVolumes: the guest's volumes its configuration leaves out of backups (backup=0), this node's guests only.
	ExcludedVolumes []string `json:"excludedVolumes"`
}

var (
	volKeyRE   = regexp.MustCompile(`^(mp[0-9]{1,3}|scsi[0-9]{1,2}|virtio[0-9]{1,2}|sata[0-9]|ide[0-9]|efidisk0|tpmstate0)$`)
	noBackupRE = regexp.MustCompile(`(?:^|,)backup=(?:0|no|off|false)(?:,|$)`)
	pbsVolRE   = regexp.MustCompile(`:backup/(ct|vm)/([1-9][0-9]{2,8})/`)
	vzdumpRE   = regexp.MustCompile(`vzdump-(lxc|qemu)-([1-9][0-9]{2,8})-`)
	typeRE     = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
)

// excludedVolumes reads a guest's configuration for volumes left out of backups.
func excludedVolumes(cf map[string]any) []string {
	out := []string{}
	for k, v := range cf {
		if volKeyRE.MatchString(k) && noBackupRE.MatchString(jstr(v)) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func nonneg(n *int64) *int64 {
	if n == nil || *n < 0 {
		return nil
	}
	return n
}

func iso(sec int64) string { return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05.000Z") }

// backupKind is the guest kind a backup entry belongs to, or "" when it says none.
func backupKind(e map[string]any) string {
	switch jstr(e["subtype"]) {
	case "lxc":
		return "lxc"
	case "qemu":
		return "qemu"
	}
	vol := jstr(e["volid"])
	if m := pbsVolRE.FindStringSubmatch(vol); m != nil {
		if m[1] == "ct" {
			return "lxc"
		}
		return "qemu"
	}
	if m := vzdumpRE.FindStringSubmatch(vol); m != nil {
		return m[1]
	}
	return ""
}

// readBackups fills d.Backups. excluded holds the backup=0 volumes of this node's guests (readDetail).
func readBackups(ctx context.Context, s linuxpkg.System, r linuxpkg.Runner, d *Discovery, now time.Time, excluded map[string][]string) {
	b := &Backups{ReadAt: now.UTC().Format("2006-01-02T15:04:05.000Z"), Storages: []BackupStorage{}, Guests: []GuestBackup{}, Complete: true}
	d.Backups = b
	type acc struct {
		g          GuestBackup
		lastAt     int64
		verifiedAt int64
	}
	byKey := map[string]*acc{}
	keys := []string{}
	for _, g := range d.Guests {
		if g.Template {
			continue
		}
		k := g.Kind + ":" + itoa(g.VMID)
		if _, dup := byKey[k]; dup {
			continue
		}
		ex := excluded[k]
		if ex == nil {
			ex = []string{}
		}
		byKey[k] = &acc{g: GuestBackup{Kind: g.Kind, VMID: g.VMID, ExcludedVolumes: ex}}
		keys = append(keys, k)
	}
	// 1. The storages this node sees, and of them those that hold backups.
	c, err := pveshGet(s, "/nodes/"+d.Node+"/storage")
	out, msg := run(ctx, r, c, err)
	var sts []map[string]any
	if msg != "" || json.Unmarshal(out, &sts) != nil {
		errf(d, "backup_storages_unreadable", "pvesh get /nodes/"+d.Node+"/storage: "+msg)
		b.Complete = false
	}
	sort.Slice(sts, func(i, j int) bool { return jstr(sts[i]["storage"]) < jstr(sts[j]["storage"]) })
	future := 0
	unreadable := []string{}
	for _, st := range sts {
		id := jstr(st["storage"])
		content := "," + jstr(st["content"]) + ","
		if !ValidStorage(id) || !strings.Contains(content, ",backup,") {
			continue
		}
		if en := jbool(st["enabled"]); en != nil && !*en {
			continue
		}
		if len(b.Storages) >= MaxBackupStorages {
			b.Complete = false
			errf(d, "backup_storages_too_many", "more than "+itoa(MaxBackupStorages)+" backup storages: the rest were not read")
			break
		}
		bs := BackupStorage{ID: id, Shared: jbool(st["shared"]), Active: jbool(st["active"]), AvailBytes: nonneg(jint(st["avail"])), TotalBytes: nonneg(jint(st["total"]))}
		if t := jstr(st["type"]); typeRE.MatchString(t) {
			bs.Type = t
		}
		if bs.Active != nil && !*bs.Active {
			// An inactive storage (unreachable PBS, unmounted share) is not read: what it holds is not known.
			unreadable = append(unreadable, id+" (inactive)")
			b.Complete = false
			b.Storages = append(b.Storages, bs)
			continue
		}
		cc, err := pveshGet(s, "/nodes/"+d.Node+"/storage/"+id+"/content")
		out, msg := run(ctx, r, cc, err)
		var es []map[string]any
		if msg != "" || json.Unmarshal(out, &es) != nil {
			unreadable = append(unreadable, id)
			b.Complete = false
			b.Storages = append(b.Storages, bs)
			continue
		}
		bs.Read = true
		b.Storages = append(b.Storages, bs)
		for _, e := range es {
			if jstr(e["content"]) != "backup" {
				continue
			}
			vm := jint(e["vmid"])
			at := jint(e["ctime"])
			if vm == nil || at == nil || *at <= 0 {
				continue
			}
			if *at > now.Add(10*time.Minute).Unix() {
				future++
				continue
			}
			kind := backupKind(e)
			var a *acc
			if kind != "" {
				a = byKey[kind+":"+strconv.FormatInt(*vm, 10)]
			} else {
				// A backup that names no kind: only a VMID one guest alone has is matched.
				for _, k := range []string{"qemu", "lxc"} {
					if x := byKey[k+":"+strconv.FormatInt(*vm, 10)]; x != nil {
						if a != nil {
							a = nil
							break
						}
						a = x
					}
				}
			}
			if a == nil {
				continue
			}
			a.g.Backups++
			state := ""
			if v, ok := e["verification"].(map[string]any); ok {
				if st := jstr(v["state"]); st == "ok" || st == "failed" {
					state = st
				}
			}
			if *at > a.lastAt {
				a.lastAt = *at
				a.g.LastBackupAt = ptr(iso(*at))
				a.g.LastBackupStorage = ptr(id)
				a.g.LastVerification = nil
				if state != "" {
					a.g.LastVerification = ptr(state)
				}
			}
			if state == "ok" && *at > a.verifiedAt {
				a.verifiedAt = *at
				a.g.LastVerifiedAt = ptr(iso(*at))
			}
		}
	}
	if len(unreadable) > 0 {
		errf(d, "backup_content_unreadable", "the content of these backup storages could not be read: "+strings.Join(unreadable, ", "))
	}
	if future > 0 {
		errf(d, "backup_time_future", itoa(future)+" backup(s) carry a time in the future and were not counted")
	}
	// 2. The guests no backup job covers.
	if c, err := pveshGet(s, "/cluster/backup-info/not-backed-up"); true {
		out, msg := run(ctx, r, c, err)
		var nb []map[string]any
		if msg != "" || json.Unmarshal(out, &nb) != nil {
			errf(d, "backup_jobs_unreadable", "pvesh get /cluster/backup-info/not-backed-up: "+msg)
		} else {
			b.NotCovered = []int{}
			for _, x := range nb {
				if v := jBoundedInt(x["vmid"], 100, maxVMID); v != nil && ValidVMID(strconv.Itoa(*v)) && len(b.NotCovered) < MaxGuests {
					b.NotCovered = append(b.NotCovered, *v)
				}
			}
			sort.Ints(b.NotCovered)
		}
	}
	// 3. This node's guests' snapshots ("current" is the live state, not a snapshot).
	failed := []string{}
	read := 0
	for _, g := range d.Guests {
		if g.Node != d.Node || g.Template || read >= MaxLocalDetail {
			continue
		}
		a := byKey[g.Kind+":"+itoa(g.VMID)]
		if a == nil {
			continue
		}
		read++
		c, err := pveshGet(s, "/nodes/"+d.Node+"/"+g.Kind+"/"+itoa(g.VMID)+"/snapshot")
		out, msg := run(ctx, r, c, err)
		var sn []map[string]any
		if msg != "" || json.Unmarshal(out, &sn) != nil {
			failed = append(failed, g.Kind+" "+itoa(g.VMID))
			continue
		}
		n, last := 0, int64(0)
		for _, x := range sn {
			if jstr(x["name"]) == "current" {
				continue
			}
			n++
			if t := jint(x["snaptime"]); t != nil && *t > last && *t <= now.Add(10*time.Minute).Unix() {
				last = *t
			}
		}
		a.g.Snapshots = ptr(n)
		if last > 0 {
			a.g.LastSnapshotAt = ptr(iso(last))
		}
	}
	if len(failed) > 0 {
		if len(failed) > 10 {
			failed = append(failed[:10], "…")
		}
		errf(d, "snapshots_unreadable", "the snapshots of these guests could not be read: "+strings.Join(failed, ", "))
	}
	for _, k := range keys {
		b.Guests = append(b.Guests, byKey[k].g)
	}
	sort.Slice(b.Guests, func(i, j int) bool {
		if b.Guests[i].VMID != b.Guests[j].VMID {
			return b.Guests[i].VMID < b.Guests[j].VMID
		}
		return b.Guests[i].Kind < b.Guests[j].Kind
	})
}

// GuestSnapshots lists a guest's snapshot names on this node, or the reason it could not.
func GuestSnapshots(ctx context.Context, h Host, node, kind string, vmid string) ([]string, string) {
	c, err := pveshGet(h.Sys, "/nodes/"+node+"/"+kind+"/"+vmid+"/snapshot")
	out, msg := run(ctx, h.Run, c, err)
	var sn []map[string]any
	if msg != "" {
		return nil, msg
	}
	if json.Unmarshal(out, &sn) != nil {
		return nil, "the snapshot list does not parse"
	}
	names := []string{}
	for _, x := range sn {
		if n := jstr(x["name"]); n != "" && n != "current" {
			names = append(names, n)
		}
	}
	return names, ""
}
