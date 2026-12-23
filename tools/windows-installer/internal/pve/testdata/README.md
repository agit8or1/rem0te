# internal/pve fixtures

Transcribed by hand, NOT recorded: there is no Proxmox VE lab. The pvesh JSON is shaped from Proxmox VE 8's documented API schema (GET /cluster/status, /cluster/resources, /cluster/tasks, /nodes/{node}/lxc|qemu/{vmid}/config, /nodes/{node}/lxc/{vmid}/status/current); pvecm status and ha-manager status are shaped from their manual pages' documented output; ceph status is shaped from Ceph's documented --format json. SIMULATED.

The files are written by `generate.py` (in this directory) from those transcribed shapes, so the scenarios stay consistent with each other; `golden.json` is then written by the Go test (`PVE_GOLDEN_UPDATE=1`). Each directory is one node (`cluster3`, the base) or a scenario that overlays it. `fixture.json` is internal/linuxfixture's format: the allowlisted tools present, the node's files under `root/`, and for each exact argv the file holding its output, its exit code and, where a later call answers differently (after an evacuation), `outs`. `containers` names each container's own fixture, which `pct exec <ctid> -- …` is answered from; the containers overlay internal/linuxpkg's `debian12/lxc-minimal` (transcribed, see that README).

Nothing here was read from a real Proxmox VE node. Replacing these with recordings from a real lab (a standalone host, a three-node cluster and a two-node cluster) is roadmap item `pve.lab-validation`.
