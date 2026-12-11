//go:build windows

package remote

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinFS is the agent's file system: the path as it is, on a fixed or
// removable local drive only (never a mapped network drive or a CD).
type WinFS struct{}

// Resolve checks the drive and lists the folders along the path.
func (WinFS) Resolve(p string) (string, []string, error) {
	if CheckPath(p) != "" {
		return "", nil, errors.New("refused")
	}
	root, err := windows.UTF16PtrFromString(strings.ToUpper(p[:3]))
	if err != nil {
		return "", nil, err
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE:
	default:
		return "", nil, errors.New("not a local drive")
	}
	cur := p[:2]
	var prefixes []string
	for _, c := range components(p) {
		cur = cur + `\` + c
		prefixes = append(prefixes, cur)
	}
	return p, prefixes, nil
}

// isReparse: a symlink, junction, mount point or any other reparse point.
func isReparse(p string, _ os.FileInfo) bool {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return true
	}
	a, err := windows.GetFileAttributes(u)
	if err != nil {
		return true
	}
	return a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// finalPath: the handle's real path (GetFinalPathNameByHandle), in DOS form.
func finalPath(f *os.File) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0) // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, both 0
	if err != nil {
		return "", err
	}
	if int(n) > len(buf) {
		return "", errors.New("path too long")
	}
	p := windows.UTF16ToString(buf[:n])
	p = strings.TrimPrefix(p, `\\?\`)
	return p, nil
}

func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// destDir (0.184, H2) is the folder an upload is written into, held open by
// handle for the whole transfer:
//   - opened as itself (FILE_FLAG_OPEN_REPARSE_POINT): a junction or mount
//     point in its place is opened, seen and refused, never followed;
//   - shared for reading and writing but not FILE_SHARE_DELETE, so nobody can
//     rename or delete it while it is held — which is what swapping it for a
//     mount point to \RPC Control needs;
//   - its own final path must be the folder the path names (a junction
//     further up is caught there).
type destDir struct {
	h    windows.Handle
	path string
}

// Folder access rights (winnt.h), not all named in x/sys.
const (
	fileListDirectory = 0x0001
	fileAddFile       = 0x0002
	fileTraverse      = 0x0020
)

// The temporary file's descriptor: SYSTEM and Administrators, nothing
// inherited from a folder a user may control.
const partSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

func openDestDir(dir string) (*destDir, string) {
	u, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, "path_refused"
	}
	h, err := windows.CreateFile(u,
		fileListDirectory|fileAddFile|fileTraverse|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, "no_folder"
		}
		return nil, "write_failed"
	}
	d := &destDir{h: h, path: dir}
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		d.Close()
		return nil, "write_failed"
	}
	if bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		d.Close()
		return nil, "reparse_point"
	}
	if bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		d.Close()
		return nil, "no_folder"
	}
	if !d.StillAt(dir) {
		d.Close()
		return nil, "path_changed"
	}
	return d, ""
}

func handlePath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) > len(buf) {
		return "", errors.New("path too long")
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}

// StillAt: the held folder's own final path is still dir.
func (d *destDir) StillAt(dir string) bool {
	p, err := handlePath(d.h)
	return err == nil && samePath(p, dir)
}

func (d *destDir) Close() {
	if d.h != 0 {
		windows.CloseHandle(d.h)
		d.h = 0
	}
}

// Create makes name inside the held folder with NtCreateFile relative to its
// handle: FILE_CREATE (never an existing file), share mode 0 (nobody else
// may open it while it is held, SYSTEM's own other handles included),
// FILE_OPEN_REPARSE_POINT, and the SYSTEM + Administrators descriptor.
func (d *destDir) Create(name string) (*os.File, error) {
	if strings.ContainsAny(name, `\/:`) {
		return nil, errors.New("not a plain name")
	}
	sd, err := windows.SecurityDescriptorFromString(partSDDL)
	if err != nil {
		return nil, err
	}
	on, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: d.h, ObjectName: on, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(*oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	// WRITE_DAC: Release sets the placed file's DACL through this handle
	// (0.187.1; without it SetSecurityInfo is Access is denied).
	err = windows.NtCreateFile(&h, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.DELETE|windows.SYNCHRONIZE|windows.WRITE_DAC, oa, &iosb, nil,
		windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), filepath.Join(d.path, name)), nil
}

type fileRenameInformation struct {
	ReplaceIfExists uint32 // BOOLEAN, in a union with a DWORD of flags
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// Place renames the open temporary file, through its own handle, to name in
// the held folder (FILE_RENAME_INFORMATION with RootDirectory = the folder's
// handle). The target is replaced only when replace is set; otherwise an
// existing one is ErrExists.
func (d *destDir) Place(f *os.File, _, name string, replace bool) error {
	if strings.ContainsAny(name, `\/:`) {
		return errors.New("not a plain name")
	}
	u, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	u = u[:len(u)-1] // no terminating NUL: FileNameLength counts bytes
	var probe fileRenameInformation
	size := int(unsafe.Offsetof(probe.FileName)) + len(u)*2
	buf := make([]byte, size+2)
	ri := (*fileRenameInformation)(unsafe.Pointer(&buf[0]))
	if replace {
		ri.ReplaceIfExists = 1
	}
	ri.RootDirectory = d.h
	ri.FileNameLength = uint32(len(u) * 2)
	copy(unsafe.Slice(&ri.FileName[0], len(u)), u)
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(windows.Handle(f.Fd()), &iosb, &buf[0], uint32(size), windows.FileRenameInformation)
	if err != nil {
		if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return ErrExists
		}
		return err
	}
	return nil
}

// Placed: where the renamed handle now is.
func (d *destDir) Placed(f *os.File, _ string) (string, error) { return finalPath(f) }

// Discard deletes the temporary file through its own handle (it is shared
// with nobody, so no name lookup is involved) and closes it.
func (d *destDir) Discard(f *os.File, _ string) {
	del := uint32(1) // FILE_DISPOSITION_INFORMATION.DeleteFile, padded
	var iosb windows.IO_STATUS_BLOCK
	_ = windows.NtSetInformationFile(windows.Handle(f.Fd()), &iosb, (*byte)(unsafe.Pointer(&del)), 1, windows.FileDispositionInformation)
	_ = f.Close()
}

// Release gives the placed file the permissions it would have had if it had
// been made there: nothing explicit, everything inherited from the folder
// (so a file sent to a user's Desktop is theirs to open). Until it is in
// place it was SYSTEM and Administrators only. Set through the handle, after
// the rename, on the file the handle is.
//
// The DACL is an explicit, present, empty one (SDDL "D:"), never
// ACLFromEntries(nil, nil): SetEntriesInAcl with no entries and no ACL to
// merge returns a NULL ACL, which ACLFromEntries dereferences (the Windows
// lab's TestLabFilesHeldFolder panicked on it), and a NULL DACL set on a file
// would grant everyone full access. An empty DACL set unprotected leaves
// exactly what the folder hands down.
func (d *destDir) Release(f *os.File) error {
	sd, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return err
	}
	empty, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if empty == nil {
		return errors.New("empty DACL not built")
	}
	return windows.SetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, empty, nil)
}
