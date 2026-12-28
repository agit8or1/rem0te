#!/usr/bin/env python3
"""Writes internal/pve's fixtures (0.275). Run from tools/windows-installer:

    python3 internal/pve/testdata/generate.py internal/pve/testdata
    PVE_GOLDEN_UPDATE=1 go test ./internal/pve -run Golden

Every output below is TRANSCRIBED: shaped by hand from Proxmox VE 8's documented
API schema (pvesh) and the manual pages' documented output (pvecm status,
ha-manager status) and Ceph's documented `status --format json`. No Proxmox VE
node was read to make them. It rewrites the whole directory, this file included,
so it copies itself back first.
"""
import json
import os
import shutil
import sys

T = sys.argv[1]  # .../internal/pve/testdata
SELF = open(__file__).read()
shutil.rmtree(T, ignore_errors=True)
os.makedirs(T, exist_ok=True)
open(os.path.join(T, "generate.py"), "w").write(SELF)
G = 1024**3
SRC = ("Transcribed by hand, NOT recorded: there is no Proxmox VE lab. The pvesh JSON is shaped from Proxmox VE 8's "
       "documented API schema (GET /cluster/status, /cluster/resources, /cluster/tasks, /nodes/{node}/lxc|qemu/{vmid}/config, "
       "/nodes/{node}/lxc/{vmid}/status/current; and from 0.276 /nodes/{node}/storage, /nodes/{node}/storage/{storage}/content, "
       "/cluster/backup-info/not-backed-up and /nodes/{node}/lxc|qemu/{vmid}/snapshot; and from 0.305.2 /storage and /nodes/{node}/disks/lvmthin); pvecm status and ha-manager status are shaped from their manual pages' "
       "documented output; ceph status is shaped from Ceph's documented --format json. SIMULATED.")
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(data if isinstance(data, str) else json.dumps(data, indent=1) + "\n")
def cmd(argv, out=None, outs=None, exit=0, err=None):
    c = {"argv": argv, "exit": exit}
    if out:
        c["out"] = out
    if outs:
        c["outs"] = outs
    if err:
        c["err"] = err
    return c


def PV(p, *extra):
    return ["/usr/bin/pvesh", "get", p, *extra, "--output-format", "json"]

NODES3 = [("pve1", 1, "10.0.0.11"), ("pve2", 2, "10.0.0.12"), ("pve3", 3, "10.0.0.13")]
def cluster_status(nodes, cluster="lab", quorate=1, online=None):
    out = []
    if cluster:
        out.append({"type": "cluster", "id": "cluster", "name": cluster, "nodes": len(nodes), "quorate": quorate, "version": 5})
    for n, nid, ip in nodes:
        out.append({"type": "node", "id": "node/" + n, "name": n, "nodeid": nid, "online": (online or {}).get(n, 1), "local": 1 if n == "pve1" else 0, "ip": ip, "level": ""})
    return out
def pvecm(nodes, quorate=True, qdevice=False):
    exp = len(nodes) + (1 if qdevice else 0)
    total = exp if quorate else 1
    quorum = exp // 2 + 1
    flags = "Quorate" if quorate else ""
    if qdevice:
        flags += " Qdevice"
    lines = ["Cluster information", "-------------------", "Name:             lab", "Config Version:   3", "Transport:        knet", "Secure auth:      on", "",
             "Quorum information", "------------------", "Date:             Mon Dec 21 10:00:00 2026", "Quorum provider:  corosync_votequorum",
             f"Nodes:            {len(nodes)}", "Node ID:          0x00000001", "Ring ID:          1.2f", f"Quorate:          {'Yes' if quorate else 'No'}", "",
             "Votequorum information", "----------------------", f"Expected votes:   {exp}", f"Highest expected: {exp}", f"Total votes:      {total}",
             f"Quorum:           {quorum}  ", f"Flags:            {flags.strip()} ", "", "Membership information", "----------------------"]
    if qdevice:
        lines.append("    Nodeid      Votes    Qdevice Name")
        for n, nid, ip in nodes:
            lines.append(f"0x{nid:08x}          1    A,V,NMW {ip}{' (local)' if n == 'pve1' else ''}")
        lines.append("0x00000000          1            Qdevice")
    else:
        lines.append("    Nodeid      Votes Name")
        for n, nid, ip in nodes:
            lines.append(f"0x{nid:08x}          1 {ip}{' (local)' if n == 'pve1' else ''}")
    return "\n".join(lines) + "\n"
def node_res(free, cpus=None):
    return [{"id": "node/" + n, "type": "node", "node": n, "status": "online", "maxmem": 64 * G, "mem": 64 * G - f * G, "maxcpu": (cpus or {}).get(n, 16), "cpu": 0.05, "uptime": 86400, "level": ""} for n, f in free]
def ha(lrm, services, quorum="OK"):
    lines = [f"quorum {quorum}", "master pve2 (active, Mon Dec 21 10:00:00 2026)"]
    for n, st in lrm:
        lines.append(f"lrm {n} ({st}, Mon Dec 21 10:00:00 2026)")
    for sid, n, st in services:
        lines.append(f"service {sid} ({n}, {st})")
    return "\n".join(lines) + "\n"
def ceph(status="HEALTH_OK", checks=None, pgs=(129, 129)):
    by = [{"state_name": "active+clean", "count": pgs[1]}]
    if pgs[0] != pgs[1]:
        by.append({"state_name": "active+undersized+degraded", "count": pgs[0] - pgs[1]})
    return {"fsid": "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "health": {"status": status, "checks": {k: {"severity": "HEALTH_WARN", "summary": {"message": k}} for k in (checks or [])}, "mutes": []},
            "pgmap": {"pgs_by_state": by, "num_pgs": pgs[0], "num_pools": 3}}
VM_BEFORE = [
 {"id": "qemu/100", "type": "qemu", "vmid": 100, "maxcpu": 2, "node": "pve1", "name": "web", "status": "running", "template": 0, "maxmem": 4 * G, "mem": 2 * G, "hastate": "started"},
 {"id": "qemu/101", "type": "qemu", "vmid": 101, "maxcpu": 4, "node": "pve1", "name": "db", "status": "running", "template": 0, "maxmem": 8 * G, "mem": 6 * G},
 {"id": "qemu/102", "type": "qemu", "vmid": 102, "maxcpu": 1, "node": "pve1", "name": "old", "status": "stopped", "template": 0, "maxmem": 2 * G, "mem": 0},
 {"id": "lxc/200", "type": "lxc", "vmid": 200, "maxcpu": 1, "node": "pve1", "name": "dns", "status": "running", "template": 0, "maxmem": 2 * G, "mem": 512 * 1024 * 1024},
 {"id": "lxc/201", "type": "lxc", "vmid": 201, "maxcpu": 1, "node": "pve2", "name": "mail", "status": "running", "template": 0, "maxmem": 2 * G, "mem": 1 * G},
 {"id": "lxc/202", "type": "lxc", "vmid": 202, "maxcpu": 1, "node": "pve1", "name": "debian-tmpl", "status": "stopped", "template": 1, "maxmem": 512 * 1024 * 1024, "mem": 0},
]
def moved(vms, where):
    out = []
    for v in vms:
        v = dict(v)
        if v["vmid"] in where:
            v["node"] = where[v["vmid"]]
        out.append(v)
    return out
VM_AFTER = moved(VM_BEFORE, {100: "pve2", 101: "pve3", 200: "pve2"})
CONFIGS = {
 ("qemu", 100): {"name": "web", "memory": "4096", "ostype": "l26", "smbios1": "uuid=5a3e9c1e-0b7d-4c2a-9f3e-1d2c3b4a5f60", "meta": "creation-qemu=8.1.5,ctime=1712345678", "net0": "virtio=BC:24:11:00:01:00,bridge=vmbr0", "scsi0": "ceph-vm:vm-100-disk-0,size=32G", "ide2": "none,media=cdrom", "digest": "0" * 40},
 ("qemu", 101): {"name": "db", "memory": "8192", "ostype": "l26", "smbios1": "uuid=7b4f0d2f-1c8e-4d3b-a04f-2e3d4c5b6a71", "meta": "creation-qemu=8.1.5,ctime=1712345999", "net0": "virtio=BC:24:11:00:01:01,bridge=vmbr0", "scsi0": "ceph-vm:vm-101-disk-0,size=64G", "efidisk0": "ceph-vm:vm-101-disk-1,efitype=4m,size=1M", "digest": "1" * 40},
 ("qemu", 102): {"name": "old", "memory": "2048", "ostype": "l26", "smbios1": "uuid=8c5a1e3a-2d9f-4e4c-b15a-3f4e5d6c7b82", "scsi0": "local-lvm:vm-102-disk-0,size=8G", "digest": "2" * 40},
 ("lxc", 200): {"arch": "amd64", "hostname": "dns", "memory": 2048, "ostype": "debian", "rootfs": "ceph-ct:vm-200-disk-0,size=8G", "mp0": "ceph-ct:vm-200-disk-1,mp=/var/cache/apt,backup=0,size=4G", "unprivileged": 1, "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:00:C8,ip=dhcp,type=veth", "digest": "3" * 40},
 ("lxc", 202): {"arch": "amd64", "hostname": "debian-tmpl", "memory": 512, "ostype": "debian", "rootfs": "local:base-202-disk-0,size=4G", "template": 1, "digest": "4" * 40},
}
# 0.276 (§281): backup evidence. Times are fixed epochs (2026-12-21), so a test that needs a fresh backup passes its own clock.
T0 = 1797818400  # 2026-12-21T02:00:00Z
STORAGES = [
 {"storage": "local", "type": "dir", "content": "iso,vztmpl,backup", "active": 1, "enabled": 1, "shared": 0, "avail": 80 * G, "total": 100 * G, "used": 20 * G},
 {"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir", "active": 1, "enabled": 1, "shared": 0, "avail": 300 * G, "total": 400 * G, "used": 100 * G},
 {"storage": "pbs", "type": "pbs", "content": "backup", "active": 1, "enabled": 1, "shared": 1, "avail": 2000 * G, "total": 4000 * G, "used": 2000 * G},
 {"storage": "ceph-vm", "type": "rbd", "content": "images", "active": 1, "enabled": 1, "shared": 1, "avail": 1200 * G, "total": 3000 * G, "used": 1800 * G},
 {"storage": "ceph-ct", "type": "rbd", "content": "rootdir", "active": 1, "enabled": 1, "shared": 1, "avail": 1200 * G, "total": 3000 * G, "used": 1800 * G},
]
# 0.305.2 (space.go): the cluster's storage configuration (pvesh get /storage) and pve1's LVM thin pool (/nodes/<node>/disks/lvmthin).
STORAGE_CFG = [
 {"storage": "local", "type": "dir", "path": "/var/lib/vz", "content": "iso,vztmpl,backup"},
 {"storage": "local-lvm", "type": "lvmthin", "vgname": "pve", "thinpool": "data", "content": "images,rootdir"},
 {"storage": "pbs", "type": "pbs", "server": "10.0.0.50", "datastore": "main", "content": "backup"},
 {"storage": "ceph-vm", "type": "rbd", "pool": "vm", "content": "images", "krbd": 0},
 {"storage": "ceph-ct", "type": "rbd", "pool": "ct", "content": "rootdir", "krbd": 1},
]
def lvmthin(meta_used_pct=10, data_used=100):
    return [{"lv": "data", "vg": "pve", "lv_type": "t", "lv_size": 400 * G, "used": data_used * G, "metadata_size": 4 * G, "metadata_used": 4 * G * meta_used_pct // 100}]
CONTENT_LOCAL = [
 {"volid": "local:backup/vzdump-lxc-200-2026_12_21-02_10_00.tar.zst", "content": "backup", "format": "tar.zst", "subtype": "lxc", "vmid": 200, "ctime": T0 + 600, "size": 812 * 1024 * 1024},
 {"volid": "local:iso/debian-12.8.0-amd64-netinst.iso", "content": "iso", "format": "iso", "ctime": T0 - 86400 * 30, "size": 631 * 1024 * 1024},
]
CONTENT_PBS = [
 {"volid": "pbs:backup/vm/100/2026-12-21T02:00:00Z", "content": "backup", "format": "pbs-vm", "subtype": "qemu", "vmid": 100, "ctime": T0, "size": 34 * G, "verification": {"state": "ok", "upid": "UPID:pbs:0000A1B2:0001C3D4:00000000:6766A100:verificationjob:pbs\\x3av-1:root@pam:"}},
 {"volid": "pbs:backup/vm/101/2026-12-20T02:00:00Z", "content": "backup", "format": "pbs-vm", "subtype": "qemu", "vmid": 101, "ctime": T0 - 86400, "size": 60 * G, "verification": {"state": "ok", "upid": "UPID:pbs:0000A1B2:0001C3D4:00000000:67654F80:verificationjob:pbs\\x3av-1:root@pam:"}},
 {"volid": "pbs:backup/vm/101/2026-12-21T02:05:00Z", "content": "backup", "format": "pbs-vm", "subtype": "qemu", "vmid": 101, "ctime": T0 + 300, "size": 61 * G, "verification": {"state": "failed", "upid": "UPID:pbs:0000A1B2:0001C3D4:00000000:6766A22C:verificationjob:pbs\\x3av-1:root@pam:"}},
 {"volid": "pbs:backup/ct/201/2026-12-21T02:20:00Z", "content": "backup", "format": "pbs-ct", "subtype": "lxc", "vmid": 201, "ctime": T0 + 1200, "size": 3 * G},
 {"volid": "pbs:backup/ct/200/2026-12-14T02:10:00Z", "content": "backup", "format": "pbs-ct", "subtype": "lxc", "vmid": 200, "ctime": T0 - 7 * 86400 + 600, "size": 3 * G, "verification": {"state": "ok", "upid": "UPID:pbs:0000A1B2:0001C3D4:00000000:675CE7B8:verificationjob:pbs\\x3av-1:root@pam:"}},
]
NOT_BACKED_UP = [{"vmid": 102, "name": "old", "type": "qemu"}]
SNAP_CURRENT = [{"name": "current", "description": "You are here!", "running": 0}]
SNAPS = {
 ("qemu", 100): [{"name": "pre-upgrade", "snaptime": T0 - 3 * 86400, "description": "before the October upgrade"}, {"name": "current", "parent": "pre-upgrade", "running": 1, "description": "You are here!"}],
 ("qemu", 101): SNAP_CURRENT, ("qemu", 102): SNAP_CURRENT, ("lxc", 200): SNAP_CURRENT, ("lxc", 201): SNAP_CURRENT,
}
def space_cmds(node):
    """0.305.2: the storage configuration and the node's thin pools (its storages are read by backup_cmds)."""
    return [cmd(PV("/storage"), "../cluster3/out/storage-config.json"), cmd(PV(f"/nodes/{node}/disks/lvmthin"), "../cluster3/out/lvmthin.json")]
def backup_cmds(node, kinds):
    """The backup-evidence reads of one node: its storages and their content, the coverage gaps, its guests' snapshots."""
    return [cmd(PV(f"/nodes/{node}/storage"), "../cluster3/out/storage.json"),
            cmd(PV(f"/nodes/{node}/storage/local/content"), "../cluster3/out/content-local.json"),
            cmd(PV(f"/nodes/{node}/storage/pbs/content"), "../cluster3/out/content-pbs.json"),
            cmd(PV("/cluster/backup-info/not-backed-up"), "../cluster3/out/not-backed-up.json")] + \
           [cmd(PV(f"/nodes/{node}/{k}/{v}/snapshot"), f"../cluster3/out/snap-{k}{v}.json") for (k, v) in kinds]
TASKS_DONE = [{"upid": "UPID:pve1:000F4240:0A1B2C3D:676A1B2C:vzdump:200:root@pam:", "node": "pve1", "type": "vzdump", "id": "200", "user": "root@pam", "starttime": 1766300000, "endtime": 1766300300, "status": "OK"}]
SVC = ["pve-cluster.service", "pvedaemon.service", "pveproxy.service", "pvestatd.service", "corosync.service"]
MSG5 = "Rem0te: this computer restarts in 5 minute(s) for approved maintenance. Save your work and log out."


LXC = "../../../../linuxpkg/testdata/debian12/lxc-minimal"
def ct_fixture(dirpath, note, machine_id, extra_root=None):
    """A container: debian12/lxc-minimal, with debian12/worker's transaction commands (their outputs read from there)."""
    wk = os.path.join(os.path.dirname(T), "..", "linuxpkg", "testdata", "debian12", "worker")
    wfx = json.load(open(os.path.join(wk, "fixture.json")))
    rel = os.path.relpath(wk, dirpath)
    cmds = []
    for c in wfx["commands"]:
        c = dict(c)
        for k in ("out", "err"):
            if c.get(k):
                c[k] = os.path.join(rel, c[k])
        if c.get("outs"):
            c["outs"] = [os.path.join(rel, o) for o in c["outs"]]
        cmds.append(c)
    w(f"{dirpath}/root/etc/machine-id", machine_id + "\n")
    for p_, data in (extra_root or {}).items():
        w(f"{dirpath}/root{p_}", data)
    w(f"{dirpath}/fixture.json", {"source": note + " The container overlays internal/linuxpkg's debian12/lxc-minimal (transcribed) and takes debian12/worker's transaction commands (openssl and libssl3 to 3.0.15-1~deb12u1, nginx held; transcribed). SIMULATED.", "base": LXC, "commands": cmds})

def base():
    d = f"{T}/cluster3"
    w(f"{d}/root/etc/pve/ceph.conf", "[global]\n\tfsid = 6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d\n")
    w(f"{d}/root/etc/pve/corosync.conf", "totem {\n  cluster_name: lab\n  version: 2\n}\n")
    w(f"{d}/root/proc/sys/kernel/random/boot_id", "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6\n")
    w(f"{d}/root/proc/sys/kernel/osrelease", "6.8.12-5-pve\n")
    w(f"{d}/root/proc/sys/kernel/hostname", "pve1\n")
    w(f"{d}/out/pveversion.txt", "pve-manager/8.3.2/3e76eec21c4a14a7 (running kernel: 6.8.12-5-pve)\n")
    w(f"{d}/out/cluster-status.json", cluster_status(NODES3))
    w(f"{d}/out/pvecm-status.txt", pvecm(NODES3))
    w(f"{d}/out/node-resources.json", node_res([("pve1", 20), ("pve2", 40), ("pve3", 50)]))
    w(f"{d}/out/ha-status.txt", ha([("pve1", "active"), ("pve2", "active"), ("pve3", "idle")], [("vm:100", "pve1", "started")]))
    w(f"{d}/out/ha-status-maint.txt", ha([("pve1", "maintenance mode"), ("pve2", "active"), ("pve3", "active")], [("vm:100", "pve2", "started")]))
    w(f"{d}/out/ceph.json", ceph())
    w(f"{d}/out/vms.json", VM_BEFORE)
    w(f"{d}/out/vms-after.json", VM_AFTER)
    w(f"{d}/out/tasks.json", TASKS_DONE)
    w(f"{d}/out/empty.txt", "")
    w(f"{d}/out/active.txt", "active\n")
    w(f"{d}/out/ct200-status.json", {"vmid": 200, "name": "dns", "status": "running", "pid": 4242, "ha": {"managed": 0}, "uptime": 3600, "type": "lxc"})
    w(f"{d}/out/ct200-status-2.json", {"vmid": 200, "name": "dns", "status": "running", "pid": 5151, "ha": {"managed": 0}, "uptime": 5, "type": "lxc"})
    for (k, v), cf in CONFIGS.items():
        w(f"{d}/out/{k}{v}-config.json", cf)
    w(f"{d}/out/storage.json", STORAGES)
    w(f"{d}/out/storage-config.json", STORAGE_CFG)
    w(f"{d}/out/lvmthin.json", lvmthin())
    w(f"{d}/out/content-local.json", CONTENT_LOCAL)
    w(f"{d}/out/content-pbs.json", CONTENT_PBS)
    w(f"{d}/out/not-backed-up.json", NOT_BACKED_UP)
    for (k, v), sn in SNAPS.items():
        w(f"{d}/out/snap-{k}{v}.json", sn)
    cmds = [
        cmd(["/usr/bin/pveversion"], "out/pveversion.txt"),
        cmd(PV("/cluster/status"), "out/cluster-status.json"),
        cmd(["/usr/bin/pvecm", "status"], "out/pvecm-status.txt"),
        cmd(PV("/cluster/resources", "--type", "node"), "out/node-resources.json"),
        cmd(["/usr/sbin/ha-manager", "status"], "out/ha-status.txt"),
        cmd(["/usr/bin/ceph", "status", "--format", "json"], "out/ceph.json"),
        cmd(PV("/cluster/resources", "--type", "vm"), outs=["out/vms.json", "out/vms-after.json"]),
        cmd(PV("/cluster/tasks"), "out/tasks.json"),
        cmd(["/usr/sbin/ha-manager", "crm-command", "node-maintenance", "enable", "pve1"], "out/empty.txt"),
        cmd(["/usr/sbin/ha-manager", "crm-command", "node-maintenance", "disable", "pve1"], "out/empty.txt"),
        cmd(["/usr/sbin/qm", "migrate", "101", "pve3", "--online", "1"], "out/empty.txt"),
        cmd(["/usr/sbin/pct", "migrate", "200", "pve2", "--restart", "1"], "out/empty.txt"),
        cmd(["/usr/sbin/qm", "migrate", "101", "pve1", "--online", "1"], "out/empty.txt"),
        cmd(["/usr/sbin/pct", "migrate", "200", "pve1", "--restart", "1"], "out/empty.txt"),
        cmd(["/usr/sbin/shutdown", "-r", "+5", MSG5], "out/empty.txt"),
        cmd(PV("/nodes/pve1/lxc/200/status/current"), outs=["out/ct200-status.json", "out/ct200-status-2.json"]),
        cmd(["/usr/sbin/pct", "reboot", "200", "--timeout", "120"], "out/empty.txt"),
    ] + [cmd(["/usr/bin/systemctl", "is-active", u], "out/active.txt") for u in SVC] \
      + [cmd(PV(f"/nodes/pve1/{k}/{v}/config"), f"out/{k}{v}-config.json") for (k, v) in CONFIGS] \
      + [dict(c, out=c["out"].replace("../cluster3/", "")) for c in backup_cmds("pve1", SNAPS) + space_cmds("pve1")]
    w(f"{d}/fixture.json", {"source": SRC + " A three-node cluster (pve1 local, pve2, pve3), Ceph HEALTH_OK, HA quorum OK, one HA VM, one plain VM and one unprivileged container on pve1. Each call of /cluster/resources --type vm after the first answers as after an evacuation (outs), and the second read of container 200's status as after its restart.",
        "tools": ["/usr/bin/pvesh", "/usr/bin/pvecm", "/usr/sbin/ha-manager", "/usr/bin/ceph", "/usr/sbin/qm", "/usr/sbin/pct", "/usr/bin/pveversion", "/usr/bin/systemctl", "/usr/sbin/shutdown"],
        "containers": {"200": "ct200"}, "commands": cmds})
    # The container: Debian 12, minimal, unprivileged; its own machine id.
    ct_fixture(f"{d}/ct200", "Container 200 of cluster3.", "3f1c2b4a5d6e7f8091a2b3c4d5e6f708")
def overlay(name, note, commands=None, remove=None, files=None, containers=None, outs=None):
    d = f"{T}/{name}"
    for p, data in (outs or {}).items():
        w(f"{d}/{p}", data)
    for p, data in (files or {}).items():
        w(f"{d}/root{p}", data)
    fx = {"source": SRC + " " + note, "base": "../cluster3", "commands": commands or []}
    if remove:
        fx["remove"] = remove
    if containers:
        fx["containers"] = containers
    w(f"{d}/fixture.json", fx)
base()
overlay("cluster3-maint", "cluster3 after the enter step: pve1 in HA maintenance mode with nothing running on it.",
        commands=[cmd(["/usr/sbin/ha-manager", "status"], "../cluster3/out/ha-status-maint.txt"), cmd(PV("/cluster/resources", "--type", "vm"), "../cluster3/out/vms-after.json")])
NODES2 = NODES3[:2]
overlay("cluster2", "A two-node cluster with no QDevice.", outs={"out/cs.json": cluster_status(NODES2), "out/pvecm.txt": pvecm(NODES2), "out/nr.json": node_res([("pve1", 20), ("pve2", 40)])},
        commands=[cmd(PV("/cluster/status"), "out/cs.json"), cmd(["/usr/bin/pvecm", "status"], "out/pvecm.txt"), cmd(PV("/cluster/resources", "--type", "node"), "out/nr.json")])
overlay("cluster2-qdevice", "A two-node cluster with a QDevice (three votes).", outs={"out/cs.json": cluster_status(NODES2), "out/pvecm.txt": pvecm(NODES2, qdevice=True), "out/nr.json": node_res([("pve1", 20), ("pve2", 40)])},
        commands=[cmd(PV("/cluster/status"), "out/cs.json"), cmd(["/usr/bin/pvecm", "status"], "out/pvecm.txt"), cmd(PV("/cluster/resources", "--type", "node"), "out/nr.json")])
overlay("ceph-warn", "cluster3 with Ceph HEALTH_WARN: an OSD down and degraded placement groups.", outs={"out/ceph.json": ceph("HEALTH_WARN", ["OSD_DOWN", "PG_DEGRADED"], (129, 112))},
        commands=[cmd(["/usr/bin/ceph", "status", "--format", "json"], "out/ceph.json")])
overlay("not-quorate", "cluster3 without quorum: two nodes offline.", outs={"out/cs.json": cluster_status(NODES3, quorate=0, online={"pve2": 0, "pve3": 0}), "out/pvecm.txt": pvecm(NODES3, quorate=False)},
        commands=[cmd(PV("/cluster/status"), "out/cs.json"), cmd(["/usr/bin/pvecm", "status"], "out/pvecm.txt")])
overlay("full", "cluster3 whose other nodes have little free memory.", outs={"out/nr.json": node_res([("pve1", 20), ("pve2", 3), ("pve3", 5)])},
        commands=[cmd(PV("/cluster/resources", "--type", "node"), "out/nr.json")])
overlay("ha-error", "cluster3 with an HA resource in the error state.", outs={"out/ha.txt": ha([("pve1", "active"), ("pve2", "active"), ("pve3", "idle")], [("vm:100", "pve1", "started"), ("ct:201", "pve2", "error")])},
        commands=[cmd(["/usr/sbin/ha-manager", "status"], "out/ha.txt")])
overlay("standalone", "A standalone Proxmox VE host: no cluster, no Ceph, no HA resources.",
        outs={"out/cs.json": cluster_status([("pve1", 0, "10.0.0.11")], cluster=None), "out/pvecm.txt": "", "out/pvecm-err.txt": "Error: Corosync config '/etc/pve/corosync.conf' does not exist - is this node part of a cluster?\n",
              "out/ha.txt": "quorum OK\n", "out/nr.json": node_res([("pve1", 20)])},
        commands=[cmd(PV("/cluster/status"), "out/cs.json"), cmd(["/usr/bin/pvecm", "status"], "out/pvecm.txt", exit=2, err="out/pvecm-err.txt"), cmd(["/usr/sbin/ha-manager", "status"], "out/ha.txt"),
                  cmd(PV("/cluster/resources", "--type", "node"), "out/nr.json")],
        remove=["/etc/pve/ceph.conf", "/etc/pve/corosync.conf"])
overlay("ct-migrated", "cluster3 after container 200 migrated to pve2: its configuration is no longer on pve1.", outs={"out/err.txt": "Configuration file 'nodes/pve1/lxc/200.conf' does not exist\n", "out/none.txt": ""},
        commands=[cmd(PV("/nodes/pve1/lxc/200/status/current"), "out/none.txt", exit=2, err="out/err.txt")])
overlay("ct-stopped", "cluster3 with container 200 stopped.", outs={"out/st.json": {"vmid": 200, "name": "dns", "status": "stopped", "ha": {"managed": 0}, "type": "lxc"}},
        commands=[cmd(PV("/nodes/pve1/lxc/200/status/current"), "out/st.json")])
overlay("ct-locked", "cluster3 with container 200 locked by a backup.", outs={"out/st.json": {"vmid": 200, "name": "dns", "status": "running", "pid": 4242, "lock": "backup", "ha": {"managed": 0}, "type": "lxc"}},
        commands=[cmd(PV("/nodes/pve1/lxc/200/status/current"), "out/st.json")])
overlay("ct-reused", "cluster3 where CTID 200 is a new container with another machine id (CTID reuse).", containers={"200": "ct200"})
ct_fixture(f"{T}/ct-reused/ct200", "A new container under CTID 200: another machine id (CTID reuse).", "aa11bb22cc33dd44ee55ff6600778899")
overlay("ct-method-a", "cluster3 where container 200 has the Rem0te management worker installed inside it (Method A).", containers={"200": "ct200"})
ct_fixture(f"{T}/ct-method-a/ct200", "Container 200 with the Rem0te management worker's unit inside it (Method A).", "3f1c2b4a5d6e7f8091a2b3c4d5e6f708", {"/etc/systemd/system/rem0te-linux-worker.service": "[Unit]\nDescription=Rem0te Linux management worker\n"})
w(f"{T}/README.md", "# internal/pve fixtures\n\n" + SRC + "\n\nThe files are written by `generate.py` (in this directory) from those transcribed shapes, so the scenarios stay consistent with each other; `golden.json` is then written by the Go test (`PVE_GOLDEN_UPDATE=1`). Each directory is one node (`cluster3`, the base) or a scenario that overlays it. `fixture.json` is internal/linuxfixture's format: the allowlisted tools present, the node's files under `root/`, and for each exact argv the file holding its output, its exit code and, where a later call answers differently (after an evacuation), `outs`. `containers` names each container's own fixture, which `pct exec <ctid> -- …` is answered from; the containers overlay internal/linuxpkg's `debian12/lxc-minimal` (transcribed, see that README).\n\nNothing here was read from a real Proxmox VE node. Replacing these with recordings from a real lab (a standalone host, a three-node cluster and a two-node cluster) is roadmap item `pve.lab-validation`.\n")
print("ok")
# Per-node views of cluster3 for the end-to-end suite: the same cluster seen by pve2's and pve3's workers.
def local_view(node, base_scn, name, note, extra_cmds=None, extra_files=None):
    cs = cluster_status(NODES3)
    for e in cs:
        if e["type"] == "node":
            e["local"] = 1 if e["name"] == node else 0
    d = f"{T}/{name}"
    w(f"{d}/out/cs.json", cs)
    w(f"{d}/root/proc/sys/kernel/hostname", node + "\n")
    for p, data in (extra_files or {}).items():
        w(f"{d}/root{p}", data)
    fx = {"source": SRC + " " + note, "base": f"../{base_scn}", "commands": [cmd(PV("/cluster/status"), "out/cs.json")] + backup_cmds(node, SNAPS) + space_cmds(node) + (extra_cmds or [])}
    w(f"{d}/fixture.json", fx)
local_view("pve2", "cluster3", "cluster3-pve2", "cluster3 as pve2's worker sees it (pve2 local).")
local_view("pve3", "cluster3", "cluster3-pve3", "cluster3 as pve3's worker sees it (pve3 local).")
local_view("pve3", "ceph-warn", "ceph-warn-pve3", "ceph-warn as pve3's worker sees it.")
local_view("pve2", "ceph-warn", "ceph-warn-pve2", "ceph-warn as pve2's worker sees it.")
overlay("cluster3-rebooted", "cluster3-maint after pve1 rebooted: a new boot id. The second read of ha-manager status and of the guests answers as after the exit step (maintenance mode off, the moved guests back on pve1).",
        commands=[cmd(["/usr/sbin/ha-manager", "status"], outs=["../cluster3/out/ha-status-maint.txt", "../cluster3/out/ha-status.txt"]), cmd(PV("/cluster/resources", "--type", "vm"), outs=["../cluster3/out/vms-after.json", "../cluster3/out/vms.json"])],
        files={"/proc/sys/kernel/random/boot_id": "7c1e2d3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f\n"})
# CT 200 seen on pve2 by pve2's worker after a migration.
vm_ct_moved = moved(VM_BEFORE, {200: "pve2"})
local_view("pve2", "cluster3", "ct-on-pve2", "cluster3 after container 200 migrated to pve2, as pve2's worker sees it.",
           extra_cmds=[cmd(PV("/cluster/resources", "--type", "vm"), "out/vms.json"), cmd(PV("/nodes/pve2/lxc/200/config"), "../cluster3/out/lxc200-config.json"),
                       cmd(PV("/nodes/pve2/lxc/201/config"), "../cluster3/out/lxc200-config.json"),
                       cmd(PV("/nodes/pve2/lxc/200/status/current"), "../cluster3/out/ct200-status.json")])
w(f"{T}/ct-on-pve2/out/vms.json", vm_ct_moved)
print("ok2")
# 0.276 (§282): a snapshot before patching. Container 200 (its second identity, as the end-to-end suite leaves it) and VM 101;
# the second read of each one's snapshot list answers as after the snapshot.
overlay("cluster3-snap", "cluster3 where container 200 and VM 101 take a Rem0te snapshot: each one's snapshot list, read before and after.",
        outs={"out/snap-ct200-after.json": SNAP_CURRENT[:0] + [{"name": "rem0te-g2-1", "snaptime": T0 + 3600, "description": ""}, {"name": "current", "parent": "rem0te-g2-1", "running": 1, "description": "You are here!"}],
              "out/snap-vm101-after.json": [{"name": "rem0te-g1-1", "snaptime": T0 + 3600, "description": ""}, {"name": "current", "parent": "rem0te-g1-1", "running": 1, "description": "You are here!"}],
              "out/empty.txt": ""},
        commands=[cmd(PV("/nodes/pve1/lxc/200/snapshot"), outs=["../cluster3/out/snap-lxc200.json", "out/snap-ct200-after.json"]),
                  cmd(PV("/nodes/pve1/qemu/101/snapshot"), outs=["../cluster3/out/snap-qemu101.json", "out/snap-vm101-after.json"]),
                  cmd(["/usr/sbin/pct", "snapshot", "200", "rem0te-g2-1"], "out/empty.txt"),
                  cmd(["/usr/sbin/qm", "snapshot", "101", "rem0te-g1-1"], "out/empty.txt")])
# A storage the node cannot read (an unreachable Proxmox Backup Server): the evidence is incomplete, never "missing".
overlay("backup-pbs-down", "cluster3 whose Proxmox Backup Server storage cannot be read.", outs={"out/pbs-err.txt": "pbs: error fetching datastores - 500 Can't connect to 10.0.0.50:8007\n", "out/none.txt": ""},
        commands=[cmd(PV("/nodes/pve1/storage/pbs/content"), "out/none.txt", exit=2, err="out/pbs-err.txt")])
print("ok3")
# A Rem0te snapshot of that name already exists on container 200: never overwritten.
overlay("cluster3-snap-again", "cluster3 where container 200 already has a snapshot rem0te-g2-1.",
        commands=[cmd(PV("/nodes/pve1/lxc/200/snapshot"), "../cluster3-snap/out/snap-ct200-after.json")])
print("ok4")
# 0.305.2 (pm.pve-snapshot-space-check): pve1's thin pool with its metadata 90% used, and one whose pools cannot be read.
overlay("thin-full", "cluster3 whose LVM thin pool on pve1 has 90% of its metadata used: a snapshot of a guest on it is refused.", outs={"out/lvmthin.json": lvmthin(meta_used_pct=90)},
        commands=[cmd(PV("/nodes/pve1/disks/lvmthin"), "out/lvmthin.json")])
overlay("thin-unread", "cluster3 whose LVM thin pools cannot be read on pve1: a snapshot of a guest on one is refused (not known).", outs={"out/err.txt": "command 'lvs' failed: exit code 5\n", "out/none.txt": ""},
        commands=[cmd(PV("/nodes/pve1/disks/lvmthin"), "out/none.txt", exit=2, err="out/err.txt")])
# 0.305.3 (pm.pve-capacity-beyond-memory): the other nodes have 2 CPUs (VM 101 has 4 vCPUs), and VM 101 on pve1's LVM thin pool.
overlay("cpu-small", "cluster3 whose other nodes have two CPUs each: VM 101 (four vCPUs) has nowhere to go.", outs={"out/nr.json": node_res([("pve1", 20), ("pve2", 40), ("pve3", 50)], {"pve2": 2, "pve3": 2})},
        commands=[cmd(PV("/cluster/resources", "--type", "node"), "out/nr.json")])
overlay("local-disk", "cluster3 where VM 101's disk is on pve1's LVM thin pool (local storage): it cannot migrate.",
        outs={"out/qemu101-config.json": dict(CONFIGS[("qemu", 101)], scsi0="local-lvm:vm-101-disk-0,size=64G")},
        commands=[cmd(PV("/nodes/pve1/qemu/101/config"), "out/qemu101-config.json")])
print("ok5")
