package fsguard

import (
	"reflect"
	"strings"
	"testing"
)

const users, authUsers, bob = "S-1-5-32-545", "S-1-5-11", "S-1-5-21-1-2-3-1001"

func full(sid string) ACE { return ACE{Type: AccessAllowedACE, Flags: 0x03, Mask: 0x1F01FF, SID: sid} }
func rx(sid string) ACE   { return ACE{Type: AccessAllowedACE, Flags: 0x03, Mask: 0x1200A9, SID: sid} }

func TestTrustedOwnerAndPlanted(t *testing.T) {
	for _, s := range []string{SIDSystem, SIDAdministrators, SIDTrustedInstaller} {
		if !TrustedOwner(s) || Planted(s, false) {
			t.Fatalf("%s should be trusted", s)
		}
		if !Planted(s, true) {
			t.Fatalf("a reparse point owned by %s is still planted", s)
		}
	}
	for _, s := range []string{"", users, bob, authUsers, SIDOwnerRights, "S-1-1-0"} {
		if TrustedOwner(s) || !Planted(s, false) {
			t.Fatalf("%q must not be trusted", s)
		}
	}
}

func TestLocked(t *testing.T) {
	ok := Object{Owner: SIDAdministrators, Protected: true, ACEs: []ACE{full(SIDSystem), full(SIDAdministrators)}}
	if !Locked(ok) {
		t.Fatal("the agent's own DACL is locked")
	}
	cases := map[string]Object{
		"not protected": {Owner: SIDSystem, ACEs: ok.ACEs},
		"user owner":    {Owner: bob, Protected: true, ACEs: ok.ACEs},
		"unread owner":  {Owner: "", Protected: true, ACEs: ok.ACEs},
		"users read":    {Owner: SIDSystem, Protected: true, ACEs: append([]ACE{rx(users)}, ok.ACEs...)},
		"null dacl":     {Owner: SIDSystem, Protected: true, NullDACL: true},
		"no admins":     {Owner: SIDSystem, Protected: true, ACEs: []ACE{full(SIDSystem)}},
		"unknown sid":   {Owner: SIDSystem, Protected: true, ACEs: append([]ACE{{Type: 0x05, Mask: 1}}, ok.ACEs...)},
	}
	for name, o := range cases {
		if Locked(o) {
			t.Errorf("%s: reported locked", name)
		}
	}
	// A deny entry grants nothing and does not unlock it.
	deny := Object{Owner: SIDSystem, Protected: true, ACEs: append([]ACE{{Type: 1, Mask: 0x1F01FF, SID: users}}, ok.ACEs...)}
	if !Locked(deny) {
		t.Fatal("a deny entry is not a grant")
	}
}

func chain(file, folder Object, up ...Object) []Object {
	return append([]Object{file, folder}, up...)
}

func TestExposed(t *testing.T) {
	pf := func(p string) Object {
		return Object{Path: p, Owner: SIDTrustedInstaller, ACEs: []ACE{full(SIDSystem), full(SIDAdministrators), rx(users), full(SIDTrustedInstaller)}}
	}
	root := Object{Path: `C:\`, Owner: SIDTrustedInstaller, ACEs: []ACE{full(SIDSystem), full(SIDAdministrators),
		{Type: AccessAllowedACE, Mask: FileAppendData, SID: authUsers},         // "create folders" at the root
		{Type: AccessAllowedACE, Flags: 0x0B, Mask: 0x1301BF, SID: authUsers}}} // Modify, inherit-only
	good := chain(pf(`C:\Program Files\X\unins000.exe`), pf(`C:\Program Files\X`), pf(`C:\Program Files`), root)
	if why := Exposed(good); why != "" {
		t.Fatalf("a Program Files uninstaller is protected: %s", why)
	}
	modify := ACE{Type: AccessAllowedACE, Flags: 0x13, Mask: 0x1301BF, SID: authUsers} // inherited Modify
	bad := map[string][]Object{
		"user-writable file":   chain(Object{Path: "f", Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), modify}}, pf("d"), root),
		"user-owned file":      chain(Object{Path: "f", Owner: bob, ACEs: []ACE{full(SIDSystem)}}, pf("d"), root),
		"unread owner":         chain(Object{Path: "f", ACEs: []ACE{full(SIDSystem)}}, pf("d"), root),
		"null dacl file":       chain(Object{Path: "f", Owner: SIDSystem, NullDACL: true}, pf("d"), root),
		"folder add file":      chain(pf("f"), Object{Path: "d", Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), {Type: 0, Mask: FileWriteData, SID: users}}}, root),
		"folder delete child":  chain(pf("f"), Object{Path: "d", Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), {Type: 0, Mask: FileDeleteChild, SID: users}}}, root),
		"folder user-owned":    chain(pf("f"), Object{Path: "d", Owner: bob, ACEs: []ACE{full(SIDSystem)}}, root),
		"C:\\Apps (inherited)": chain(Object{Path: `C:\Apps\x.exe`, Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), full(SIDAdministrators), modify}}, Object{Path: `C:\Apps`, Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), full(SIDAdministrators), modify}}, root),
		"ancestor rename":      chain(pf("f"), pf("d"), Object{Path: `C:\Tools`, Owner: SIDAdministrators, ACEs: []ACE{full(SIDSystem), {Type: 0, Mask: Delete, SID: users}}}, root),
		"ancestor user-owned":  chain(pf("f"), pf("d"), Object{Path: `C:\Users\bob`, Owner: bob, ACEs: []ACE{full(SIDSystem)}}, root),
		"unknown object ace":   chain(pf("f"), Object{Path: "d", Owner: SIDSystem, ACEs: []ACE{{Type: AccessAllowedObjectACE, Mask: FileWriteData}}}, root),
		"generic write":        chain(Object{Path: "f", Owner: SIDSystem, ACEs: []ACE{{Type: 0, Mask: GenericWrite, SID: users}}}, pf("d"), root),
		"nothing read":         {pf("f")},
	}
	for name, c := range bad {
		if why := Exposed(c); why == "" {
			t.Errorf("%s: not exposed", name)
		}
	}
	// A deny entry, an inherit-only entry and a read grant never expose.
	fine := chain(Object{Path: "f", Owner: SIDSystem, ACEs: []ACE{full(SIDSystem), {Type: 1, Mask: 0x1F01FF, SID: users}, {Type: 0, Flags: InheritOnlyACE, Mask: 0x1F01FF, SID: users}, rx(users)}}, pf("d"), root)
	if why := Exposed(fine); why != "" {
		t.Fatalf("exposed: %s", why)
	}
	// The root's "create folders" for every user is not a way to replace an
	// existing folder.
	if why := Exposed(chain(pf("f"), pf("d"), root)); why != "" || !strings.Contains(Exposed(bad["folder add file"]), "folder") {
		t.Fatalf("root: %q", why)
	}
}

func TestAncestors(t *testing.T) {
	cases := map[string][]string{
		`C:\Program Files\X\unins000.exe`: {`C:\Program Files\X`, `C:\Program Files`, `C:\`},
		`C:\x.exe`:                        {`C:\`},
		`D:\a\b.exe`:                      {`D:\a`, `D:\`},
	}
	for in, want := range cases {
		if got := Ancestors(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q", in, got)
		}
	}
}
