//go:build windows

package fsguard

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Read returns path's owner and DACL. It never changes anything. An owner
// that cannot be read is "" (Exposed and Planted treat that as untrusted).
func Read(path string) (Object, error) {
	o := Object{Path: path}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return o, err
	}
	return FromSD(path, sd)
}

// FromSD decodes a security descriptor already read (by handle or by name).
func FromSD(path string, sd *windows.SECURITY_DESCRIPTOR) (Object, error) {
	o := Object{Path: path}
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		o.Owner = owner.String()
	}
	if ctl, _, err := sd.Control(); err == nil {
		o.Protected = ctl&windows.SE_DACL_PROTECTED != 0
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// No DACL present (or an explicit NULL DACL): every right to everyone.
		o.NullDACL = true
		return o, nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return o, err
		}
		a := ACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		switch a.Type {
		case 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0F, 0x10:
			// Object ACEs keep their SID after GUIDs; none belongs on a file.
			// Its SID is left unread, so an allowing one counts as a stranger.
		default:
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		o.ACEs = append(o.ACEs, a)
	}
	return o, nil
}
