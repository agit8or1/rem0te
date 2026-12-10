package enforce

import "testing"

// 0.189 (§179): a saved value put back by RestoreArgs never starts with "-",
// so nothing in the SYSTEM-only settings file can become an option of its
// own on rustdesk.exe's command line.
func TestRestoreArgsRefusesLeadingDash(t *testing.T) {
	for _, v := range []string{"-", "--password", "--config", "-1", "-Y"} {
		if got := RestoreArgs("enable-keyboard", v); got != nil {
			t.Fatalf("RestoreArgs(%q) = %v, want nil", v, got)
		}
	}
	for _, v := range []string{"", "Y", "N", "view", "custom", "120", "a-b", "a.b:c"} {
		got := RestoreArgs("enable-keyboard", v)
		if len(got) != 3 || got[0] != "--option" || got[1] != "enable-keyboard" || got[2] != v {
			t.Fatalf("RestoreArgs(%q) = %v, want [--option enable-keyboard %q]", v, got, v)
		}
	}
	long := make([]byte, 65)
	for i := range long {
		long[i] = 'a'
	}
	if RestoreArgs("enable-keyboard", string(long)) != nil {
		t.Fatal("a 65-character value was accepted")
	}
	if RestoreArgs("enable-keyboard", string(long[:64])) == nil {
		t.Fatal("a 64-character value was refused")
	}
}
