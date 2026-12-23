//go:build windows && labwindows

package main

// The Windows lab for windows.localadmin.rotate@1 (0.268, §271,
// sec.local-admin-passwords), on a disposable GitHub runner (REM0TE_LAB=1).
//
// What it proves on real Windows, and only this:
//   - the agent reads the Windows LAPS policy roots and legacy LAPS's
//     AdmPwdEnabled, and ReadLapsState decides from them;
//   - on the disposable runner, when no LAPS manages passwords there, a
//     throwaway account is created as a local administrator through
//     winLocalAdmin.Create, its password is checked with a network logon
//     (verified), set again through SetPassword, the new one is verified and
//     the old one rejected, and the account is deleted. The passwords come
//     from action.GeneratePassword and are never printed.
//
// What it does NOT prove: Windows LAPS detection on a computer Entra ID or a
// domain actually manages, a hardened computer that denies local accounts a
// network logon (which the action treats as "restricted"), or the full plan
// through the signed agent. Those need lab computers
// (sec.local-admin-passwords-windows-validation).

import (
	"crypto/rand"
	"math/big"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func labIntn(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	return int(n.Int64()), err
}

func TestLabLocalAdminDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "security/local-admin-passwords")
	h := winLocalAdmin{}
	st := action.ReadLapsState(h)
	reason, _ := st.Conflict()
	n.Logf("LAPS: windows %s (source %q, backup %q), legacy %s; refusal %q", st.WindowsLaps, st.Source, st.BackupDirectory, st.LegacyLaps, reason)
	if st.WindowsLaps == "unknown" || st.LegacyLaps == "unknown" {
		t.Fatalf("the LAPS roots could not be read on the runner: %+v", st)
	}
	if reason != "" {
		t.Skipf("LAPS manages passwords on this runner (%s): nothing is created", reason)
	}
	const name = "rem0te-lab-la"
	if a, err := h.Account(name); err != nil || a.Exists {
		t.Fatalf("the lab account must not exist first: %+v %v", a, err)
	}
	pw1, err := action.GeneratePassword(24, "alnum_symbols", labIntn)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Create(name, string(pw1)); err != nil {
		t.Fatalf("create: %v", err)
	}
	defer func() {
		u, _ := windows.UTF16PtrFromString(name)
		procNetUserDel.Call(0, uintptr(unsafe.Pointer(u)))
		if a, _ := h.Account(name); a.Exists {
			t.Errorf("the lab account was not deleted")
		}
	}()
	a, err := h.Account(name)
	if err != nil || !a.Exists || !a.Administrator || a.BuiltIn {
		t.Fatalf("created account read back as %+v (%v)", a, err)
	}
	if c, words, err := h.VerifyLogon(name, string(pw1)); err != nil || c != action.LogonVerified {
		t.Fatalf("the first password's logon check: %s %s %v", c, words, err)
	}
	pw2, _ := action.GeneratePassword(24, "alnum_symbols", labIntn)
	if err := h.SetPassword(name, string(pw2)); err != nil {
		t.Fatalf("set: %v", err)
	}
	if c, _, err := h.VerifyLogon(name, string(pw2)); err != nil || c != action.LogonVerified {
		t.Fatalf("the new password's logon check: %s %v", c, err)
	}
	if c, _, err := h.VerifyLogon(name, string(pw1)); err != nil || c != action.LogonRejected {
		t.Fatalf("the old password was not rejected: %s %v", c, err)
	}
	n.Logf("created, verified, rotated, verified, old rejected, deleted")
}
