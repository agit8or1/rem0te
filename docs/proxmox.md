# Proxmox VE (0.275, 0.276)

Rem0te manages Proxmox VE nodes, clusters and their containers through the
Linux management worker (the Linux installer's `--worker` option, see
[Linux updates](linux-updates.md)). Three things are built:

- **Discovery.** Each node's worker sends a signed statement of its node,
  cluster and guests, shown per customer under **Patching → Proxmox VE**.
- **Rolling maintenance.** A cluster is maintained one node at a time:
  evacuate, install the node's approved updates, reboot, verify, leave
  maintenance, soak, then the next node. Any failure halts it for a person.
- **Containers (LXC).** A container is patched either from inside, by a
  Rem0te worker installed in it (*Method A*), or from its node, with no agent
  in it (*Method B*). Never both.
- **Backups (0.276).** What each node reads about its cluster's backups and
  snapshots, a per-cluster backup policy that refuses patching past a missing,
  old, unverified or unknown backup, and a pre-patch snapshot as an approved
  action. Rem0te never restores anything.

**Not yet validated.** Tested only against transcribed `pvesh`, `pvecm`,
`ha-manager` and `ceph` output shaped from Proxmox VE's documentation, and a
simulated worker; never on a real node. It needs a real PVE lab (standalone,
a 3-node and a 2-node cluster) before production use.

## Discovery

**Discover** on a node in Patching → Proxmox VE, once its worker's first
signed Linux scan has pinned its key. A low-risk plan (one approver, nothing
changed); the worker runs each as a fixed argument list from compiled-in
absolute paths, never through a shell:

| Command | What it reads |
|---|---|
| `pvesh get /cluster/status --output-format json` | Cluster name, quorum, members, which node is this one |
| `pvecm status` | Expected and total votes, the quorum, a QDevice, each member's votes |
| `pvesh get /cluster/resources --type node --output-format json` | Each node's memory and CPUs, for room to move guests |
| `ha-manager status` | HA quorum, the master, each node's local resource manager (maintenance mode), each HA resource's state |
| `ceph status --format json` | Ceph health and placement groups, only where `/etc/pve/ceph.conf` exists |
| `pvesh get /cluster/resources --type vm --output-format json` | Every VM and container: node, state, template, lock, HA state |
| `pvesh get /nodes/<node>/<lxc\|qemu>/<vmid>/config --output-format json` | For this node's own guests: privileged or not, OS type, a VM's SMBIOS UUID and creation time, MAC addresses, the storages its volumes are on |
| `pvesh get /cluster/tasks --output-format json` | Running migrations and backups |
| `pvesh get /storage`, `/nodes/<node>/disks/lvmthin` | Each LVM-thin storage's pool, and its data and metadata use (0.305) |

The statement (`rem0te-pve-discovery/1`), signed with the node's device key,
is verified under the key its first signed Linux scan pinned, and must name the
sending device and be newer than its last. A fact the node cannot read is *not
known*, and every safety rule refuses on not known.

**Schedule…** (0.311) proposes a standing schedule of this read-only
discovery from one node, every 6 or 12 hours. Two approvers approve it once
on the approval signer, also for a customer in direct mode; after that each
run is signed without asking, until it expires (90 days) or is revoked
under Automation → Schedules. No other Linux worker action can be scheduled
this way.

## Rolling maintenance

Start one on a cluster's **Guests and maintenance** panel. It needs the Linux
approvers' reach over the customer, a discovery under 30 minutes old, a worker
on every node, and every safety rule passing for the first node. Choose:

- **Running VMs not managed by HA**: moved online, or *I move them first*
  (the step refuses while any still runs).
- **Running containers not managed by HA**: *I move them first*, or moved with
  a restart, which is downtime (only with **Downtime is authorized**).
- **Reboot**: only when the node's signed scan says one is required (not known
  never reboots), each node (authorized), or never.
- **Install the node's approved updates**, and a **soak** before the next node.

The HA manager moves HA-managed guests when the node enters maintenance mode.
A standalone host's guests stop while it reboots: downtime must be authorized.

### Steps

| Step | Plan | What happens on the node |
|---|---|---|
| Enter | `linux.pve.node.maintenance@1` (`enter`), two approvers, never direct | Discovers again and refuses on any failed rule; then `ha-manager crm-command node-maintenance enable <node>`, each plain running VM `qm migrate <vmid> <node> --online 1`, each container (downtime authorized) `pct migrate <ctid> <node> --restart 1`, then waits (up to 40 minutes) until nothing runs on the node |
| Install | `linux.packages.install@1` | The node's approved, previewed transaction ([Linux updates](linux-updates.md)); with nothing approved, nothing is installed (the history says so) |
| Reboot | `linux.pve.node.reboot@1`, two approvers, never direct | Only in maintenance mode with nothing running on it and quorum without it: `shutdown -r +N` with a fixed message |
| Exit | `linux.pve.node.maintenance@1` (`exit`), two approvers | Online, a new boot id and the expected kernel (after a reboot), `pve-cluster`, `pvedaemon`, `pveproxy`, `pvestatd` (and `corosync` in a cluster) active, Ceph `HEALTH_OK` with every placement group active+clean (waits up to 30 minutes), quorum and HA sound; then `node-maintenance disable`, and the guests Rem0te moved go back |
| Soak | none | Waits the chosen minutes before the next node |

Each later step is asked for only after the portal decides again from a
signed discovery newer than the previous step.

### Safety rules

A step is refused, and the rollout halted, when:

- the cluster is not quorate, or quorum or the votes cannot be read;
- the votes left without the node are fewer than quorum needs;
- the cluster has two nodes and no QDevice (*a two-node cluster without a
  QDevice loses quorum when one node goes down: Rem0te never maintains one*);
- another node is offline, or already in HA maintenance mode;
- the HA manager has no quorum, or an HA resource is in error, fence or
  recovery;
- Ceph is configured and not `HEALTH_OK`, or a placement group is not
  active+clean;
- a migration is running anywhere in the cluster, or a backup on the node;
- a guest on the node is locked; one that must move has nowhere with room
  (10% memory headroom, its vCPUs: 0.305) or is on storage only this node has
  (0.305); or one you would move still runs there. Replication and HA groups
  are not checked.

Rem0te never changes expected votes, never removes a node, never disables
fencing, never sets a Ceph flag and never touches corosync. The same rules are
written twice, on the node (`internal/pve/safety.go`) and in the portal
(`proxmox/pve-model.ts`), and a test holds both to one list of answers.

### Halts

A failed step, a rejected or expired plan, an outcome never reported, or a
failed rule halts the rollout, and the customer's confirmed recipients are
told. A halted rollout never goes on by itself or moves node: **Resume** (with
a note) asks for the same step again; **Cancel maintenance** withdraws the
waiting plan and leaves the node as it is. The containment pause and a
blackout hold a step until they end; from 0.303 a step's plan approved before
a blackout began also waits (past its window it expires and the rollout halts).

### One node per cluster

Only one rolling maintenance per cluster can be running or halted. A node's
updates are installed only as its own rollout's install step: a person's
install, a download or a Linux maintenance window on a Proxmox VE node is
refused (`PVE_NODE_NEEDS_ROLLOUT`). A node is never rebooted through
`linux.reboot@1`.

## Containers (LXC)

Open a container in the guest list. It is patched by exactly one method:

- **Method A** — Rem0te's worker runs inside it (enrolled like any Linux
  device). It is Method A when its node finds the worker's unit file inside it,
  when a person linked it to that device (**Link**), or when a device of the
  same customer with a worker carries one of its MAC addresses. Then everything
  below is refused, and that device is patched as any Linux device; while its
  node is in maintenance, or a Method B change of it is in flight, its own
  install waits.
- **Method B** — from its node. **Scan**, **Preview updates**, **Install
  preview** and **Restart container** are plans for the node's worker:
  scanning reads only (one approver), installing and restarting need two.

Method B runs the container's own package manager through
`pct exec <ctid> -- <tool>`, where the tool is one of the package library's
allowlisted executables (never a shell), and reads the container's files from
its own root through `/proc/<pid>/root`, refusing any path or link that leads
out of it. It acts only on a container that is on this node, running (a stopped
container is never started to be patched), not a template, not locked, and
whose node is not in maintenance. A preview never names a kernel package or a
held one: a container shares its node's kernel. An install is the previewed
transaction exactly, simulated again inside the container first, and succeeds
only when the container's package database shows every approved version.
Restarting uses `pct reboot <ctid> --timeout 120`; the node is never
restarted for a container.

**Rule and window** (0.311): a container may have its own weekly window and
a rule for which updates a scheduled preview names (all, only these, all
except these). In the window Rem0te asks for a scan, then a preview; each
waits for its approver. An install is never asked for: it is still a preview
two people approve. The rule is bound to cluster, CTID and the container's
creation time, so a new container under the same CTID does not inherit it,
and a container whose creation time the discovery did not read cannot have
one.

### Identity, migration and CTID reuse

A container's identity is a fingerprint: SHA-256 over its CTID and its own
`/etc/machine-id`, read on its first scan from its node. Installs and restarts
name it, and the node refuses a container whose fingerprint is not the one
named (`ct_identity_changed`): a new container under an old CTID is never
treated as the old one. The portal then retires the old identity (its history
stays) and the CTID starts again with no identity until a signed scan. A VM's
identity is its SMBIOS UUID and creation time. A container that vanished from
the cluster and came back is treated as new until its fingerprint shows
otherwise.

A container that moved shows its new node and where it came from; its next
plans go to the new node, and one still waiting for the old node is refused
there (`ct_not_on_this_node`).

## Backups and snapshots (0.276)

**Evidence.** Each discovery also reads, with the same fixed `pvesh get`
commands as the rest of it:

| Read | What it gives |
|---|---|
| `/nodes/<node>/storage` | The storages the node sees; those whose content includes backups are read further. Type, shared or local, active, free and total space. |
| `/nodes/<node>/storage/<id>/content` | Every backup archive on that storage (vzdump on a directory or NFS storage, or a Proxmox Backup Server snapshot), its time and, on PBS, its verification state. |
| `/cluster/backup-info/not-backed-up` | The guests no backup job covers. |
| `/nodes/<node>/<kind>/<vmid>/snapshot` | The node's own guests' snapshots (other nodes' show as not read). |

The console lists a guest's volumes left out of backups (`backup=0`). Three
things are kept apart, never standing in for one another:

| | What it is | What it is not |
|---|---|---|
| Snapshot | A point on the guest's own storage | A backup: it is lost with that storage |
| Successful backup | An archive that exists on a backup storage (vzdump deletes the archive of a failed run) | Verified |
| Verified backup | An archive Proxmox Backup Server's verification job checked | A tested restore |

Only a restore proves a guest can be restored, and Rem0te never restores,
rolls back or deletes a backup or a snapshot.

**The backup policy.** A cluster's policy (cluster view → *Backups*, set by
whoever approves Linux updates for the customer, audited) asks for a backup at
most *N* hours old, optionally one PBS verified, before:

- each node's **enter** and **install** steps of a rolling maintenance: every
  guest on the node and every guest moved off it. A step that fails it halts
  the rollout (code `BACKUP_MISSING`, `BACKUP_STALE`, `BACKUP_NOT_VERIFIED` or
  `BACKUP_EVIDENCE_UNAVAILABLE`); a person resumes it once a backup ran and
  the cluster was discovered again. A rollout is refused at the start for the
  first node the same way.
- an install in a container, from its node (Method B) or by the worker
  inside a linked container (Method A).

**Unknown refuses.** No evidence (a discovery from a 0.275 worker, or the
guests could not be read), a backup storage whose content could not be read
with nothing found elsewhere, a discovery more than six hours old, a backup
time after the server's clock, or a stored policy that does not read: each is
refused, never treated as backed up.

**Every node's evidence (0.300).** A discovery reads the storages its own
node sees: shared storage (PBS, NFS) shows every guest's backups, but a
`vzdump` on another node's local directory is seen only by that node. From
0.300 each node keeps its own latest evidence, and the cluster's evidence is
the merge of every node discovered within the last six hours: a guest's
newest backup is the newest any node saw, its snapshots and excluded volumes
come from the node that hosts it, and the evidence is complete only if every
merged node's was. A node not discovered in that time adds nothing, so a
guest whose only backup is on its local storage is still refused as
missing, never passed: discover that node too. The merge happens when a
discovery arrives, so evidence a node reported can be up to twice the six
hours old before the next discovery replaces it; each backup is still graded
by its own time. Two nodes' storages with the same name (`local`) are listed
once. Proven by unit tests over transcribed fixtures; not on a real cluster.

**A snapshot before patching.** *Snapshot* on a guest asks for
`linux.pve.snapshot@1`: its node takes one snapshot named
`rem0te-g<generation>-<n>` (`pct snapshot` or `qm snapshot`), only of a guest
on that node, not a template, not locked, never over an existing name, and
the plan succeeds only when the node's own snapshot list then names it. It is
high risk, signed by two approvers: a snapshot uses space on the guest's own
storage, and a full thin pool stops every guest on it, so it is refused when
any of the guest's storages, or its thin pool's data or metadata, would keep
under 15% free, or is not known (`SNAPSHOT_SPACE_LOW`, `SNAPSHOT_SPACE_UNKNOWN`;
the portal reads the guest's own node's discovery). A snapshot of a running
VM is of its disks only (no memory). Rem0te never deletes one: remove old
snapshots on the node yourself. A policy may require a verified Rem0te
snapshot of a container within *N* hours before an install in it
(`SNAPSHOT_REQUIRED`, `SNAPSHOT_STALE`).

**Not built.** A backup before patching (`vzdump` as an action) is not
offered: the policy requires the evidence of one instead. Proxmox Backup
Server is read only through the node's storage view, never directly.

## Not built yet

- Containers whose configuration has no creation time (`meta: ctime`) cannot
  have a rule; whether real LXC configurations carry one needs the lab.
- A backup by Rem0te before patching, or reading other nodes' local backups:
  the policy refuses instead.
- Whether `pct exec` keeps the non-interactive environment needs the lab.
- One Method B action of each kind runs at a time per node (the plan rules are
  per device, and Method B's device is the node).

See [security invariants](security-invariants.md) §278, §279, §280, §281 and §282.
