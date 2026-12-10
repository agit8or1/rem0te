// Package fsguard decides (0.184) whether a file system object on Windows is
// one only SYSTEM and the administrators control. It is pure: the security
// descriptors are read by read_windows.go (Windows only) and handed in, so
// every decision here is tested on every platform.
//
// Two callers:
//   - SecureDir (platform_windows.go): the agent's own directories. An entry
//     whose owner is anyone but SYSTEM, Administrators or TrustedInstaller,
//     whose owner cannot be read, or that is a reparse point, was planted
//     (Planted). A directory whose DACL is not exactly the agent's protected
//     SYSTEM + Administrators grant is re-locked (Locked).
//   - The program removal (internal/action/remove.go): an uninstaller that a
//     standard user could replace, or whose folder they could write to, is
//     never run as SYSTEM (Exposed).
//
// Only a SID is compared, never a name ("Administrators" is localised).
package fsguard

import "strings"

// Well-known SIDs.
const (
	SIDSystem           = "S-1-5-18"
	SIDAdministrators   = "S-1-5-32-544"
	SIDTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	SIDOwnerRights      = "S-1-3-4"
)

// ACE flags and types as Windows encodes them.
const (
	InheritOnlyACE         = 0x08
	AccessAllowedACE       = 0x00
	AccessAllowedCallback  = 0x09
	AccessAllowedObjectACE = 0x05
)

// Access mask bits. On a folder FILE_WRITE_DATA is "add a file",
// FILE_APPEND_DATA "add a subfolder" and FILE_DELETE_CHILD "delete what is
// inside, whatever its own ACL says".
const (
	FileWriteData   = 0x00000002
	FileAppendData  = 0x00000004
	FileWriteEA     = 0x00000010
	FileDeleteChild = 0x00000040
	Delete          = 0x00010000
	WriteDAC        = 0x00040000
	WriteOwner      = 0x00080000
	GenericAll      = 0x10000000
	GenericWrite    = 0x40000000
	MaximumAllowed  = 0x02000000
)

// FileWrite: rights on a file that let its holder change what runs.
const FileWrite = FileWriteData | FileAppendData | FileWriteEA | Delete | WriteDAC | WriteOwner | GenericAll | GenericWrite | MaximumAllowed

// FolderWrite: rights on the folder that holds it that let its holder put a
// file beside it (a DLL the uninstaller loads), or delete and replace it.
const FolderWrite = FileWriteData | FileAppendData | FileDeleteChild | Delete | WriteDAC | WriteOwner | GenericAll | GenericWrite | MaximumAllowed

// AncestorWrite: rights on a folder further up that let its holder move the
// folder below aside and put another in its place. Adding a subfolder is
// not among them (every user may add one at a drive's root).
const AncestorWrite = FileDeleteChild | Delete | WriteDAC | WriteOwner | GenericAll | MaximumAllowed

// ACE is one access control entry.
type ACE struct {
	Type  uint8  // AccessAllowedACE, AccessDeniedACE (1), ...
	Flags uint8  // InheritOnlyACE among them
	Mask  uint32 // access mask
	SID   string // S-1-...
}

// Object is one file or folder's owner and DACL, as read.
type Object struct {
	Path      string
	Owner     string // "" when it could not be read
	Protected bool   // SE_DACL_PROTECTED
	NullDACL  bool   // no DACL at all: everyone has every right
	ACEs      []ACE
}

// TrustedOwner: SYSTEM, Administrators or TrustedInstaller.
func TrustedOwner(sid string) bool {
	switch sid {
	case SIDSystem, SIDAdministrators, SIDTrustedInstaller:
		return true
	}
	return false
}

// Planted: an entry in one of the agent's directories that a non-administrator
// could have put there. A reparse point always is (it redirects whatever
// SYSTEM does next); so is an owner that is not trusted, or that could not be
// read.
func Planted(owner string, reparse bool) bool {
	return reparse || !TrustedOwner(owner)
}

func allows(a ACE) bool {
	switch a.Type {
	case AccessAllowedACE, AccessAllowedCallback, AccessAllowedObjectACE:
		return true
	}
	return false
}

// Locked: the DACL is exactly the agent's — protected from inheritance, and
// every entry that grants anything names SYSTEM or Administrators.
func Locked(o Object) bool {
	if o.NullDACL || !o.Protected || !TrustedOwner(o.Owner) {
		return false
	}
	sy, ba := false, false
	for _, a := range o.ACEs {
		if !allows(a) {
			continue
		}
		switch a.SID {
		case SIDSystem:
			sy = true
		case SIDAdministrators:
			ba = true
		default:
			return false
		}
	}
	return sy && ba
}

// writer: the first entry that grants a right in mask to someone who is not
// SYSTEM, Administrators or TrustedInstaller ("" when none does). An entry
// that applies only to children (inherit-only) grants nothing on the object.
// OWNER RIGHTS stands for the owner, which Exposed has already checked.
func writer(o Object, mask uint32) string {
	if o.NullDACL {
		return "everyone (no DACL)"
	}
	for _, a := range o.ACEs {
		if !allows(a) || a.Flags&InheritOnlyACE != 0 || a.Mask&mask == 0 {
			continue
		}
		if TrustedOwner(a.SID) || a.SID == SIDOwnerRights {
			continue
		}
		if a.SID == "" {
			return "an entry whose SID could not be read"
		}
		return a.SID
	}
	return ""
}

// Exposed decides whether an executable SYSTEM is about to run could have
// been replaced, or had a file put beside it, by someone other than SYSTEM,
// Administrators or TrustedInstaller. chain is the file, then the folder that
// holds it, then each folder above it up to and including the drive's root.
// It answers why ("" when it is protected). Anything not read is exposed:
// fail closed.
func Exposed(chain []Object) string {
	if len(chain) < 2 {
		return "the uninstaller's file and folder permissions could not be read"
	}
	for i, o := range chain {
		what := "the uninstaller"
		mask := uint32(FileWrite)
		switch {
		case i == 1:
			what, mask = "the uninstaller's folder", FolderWrite
		case i > 1:
			what, mask = "a folder above the uninstaller ("+o.Path+")", AncestorWrite
		}
		if o.Owner == "" {
			return what + ": its owner could not be read"
		}
		// Every owner may rewrite its own DACL, so an untrusted owner anywhere
		// along the chain is exposure whatever the DACL says: the owner of a
		// folder can grant itself the right to move what is inside it.
		if !TrustedOwner(o.Owner) {
			return what + " is owned by " + o.Owner + ", not SYSTEM, Administrators or TrustedInstaller"
		}
		if who := writer(o, mask); who != "" {
			return what + " can be changed by " + who
		}
	}
	return ""
}

// Ancestors lists a Windows path's folders from the one that holds it up to
// and including the drive's root: C:\a\b\x.exe → C:\a\b, C:\a, C:\.
func Ancestors(winPath string) []string {
	var out []string
	p := winPath
	for {
		i := strings.LastIndexByte(p, '\\')
		if i < 0 {
			return out
		}
		if i == 2 && len(p) > 2 && p[1] == ':' {
			out = append(out, p[:3])
			return out
		}
		p = p[:i]
		out = append(out, p)
	}
}

// GrantsWrite: does the folder's DACL let anyone but SYSTEM, Administrators
// or TrustedInstaller add, change or remove what is in it? (An untrusted
// owner is Planted's business.)
func GrantsWrite(o Object) bool { return writer(o, FolderWrite) != "" }
