package linuxpkg

import "testing"

func TestProxmoxNode(t *testing.T) {
	st, run := scanScenario(t, "proxmox8", false)
	noMisses(t, run)
	if st.Proxmox == nil || st.Proxmox.Node != "pve1" || st.Proxmox.PveVersion != "8.3.2" || st.Proxmox.Cluster == nil || *st.Proxmox.Cluster != "homelab" {
		t.Fatalf("proxmox: %+v", st.Proxmox)
	}
	if st.Virt.Kind != "none" || st.Virt.Container == nil || *st.Virt.Container {
		t.Fatalf("virt: %+v", st.Virt)
	}
	for _, n := range []string{"proxmox-ve", "pve-manager", "libpve-common-perl", "zfsutils-linux", "ceph-common", "grub-pc", "proxmox-kernel-6.8.12-5-pve-signed"} {
		u := findUpdate(st.Updates, n)
		if u == nil || !u.Protected {
			t.Errorf("%s must be protected on a Proxmox VE node: %+v", n, u)
		}
		if u != nil && n != "grub-pc" && u.Security != nil {
			t.Errorf("%s comes from a repository without a security pocket: security must be unknown", n)
		}
	}
	if u := findUpdate(st.Updates, "proxmox-kernel-6.8.12-5-pve-signed"); u == nil || !u.Kernel {
		t.Errorf("the Proxmox kernel is a kernel: %+v", u)
	}
	if u := findUpdate(st.Updates, "curl"); u == nil || u.Protected || u.Security == nil || !*u.Security {
		t.Errorf("curl: %+v", u)
	}
	if st.Reboot.Required == nil || *st.Reboot.Required || st.Reboot.Mechanism != "needrestart" {
		t.Errorf("reboot: %+v", st.Reboot)
	}
	// The same names off a Proxmox node are not infrastructure (bootloaders always are).
	if IsProtected(PMApt, "ceph-common", false) || IsProtected(PMApt, "zfsutils-linux", false) || !IsProtected(PMApt, "grub-pc", false) {
		t.Error("protection outside Proxmox")
	}
}
