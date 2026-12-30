//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/fsguard"
)

type winPlatform struct {
	paths agent.Paths
	log   io.Writer
}

func (w *winPlatform) out() io.Writer {
	if w.log == nil {
		return os.Stdout
	}
	return io.MultiWriter(os.Stdout, w.log)
}

// SYSTEM and Administrators, full control, inherited; nothing inherited from
// the parent (ProgramData grants Users create rights by default, which is
// exactly how a planted file ends up at the path an elevated step executes).
const secureSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// SecureDir creates dir, or takes an existing one back, so that only SYSTEM
// and Administrators own and control it and everything in it (0.184, H1).
//
// Until 0.184 an existing directory only had its DACL replaced. Standard
// users may create folders in ProgramData and own what they create, and an
// owner may always rewrite its DACL, so a user who made C:\ProgramData\Rem0te
// before the first signed install kept control of it after SecureDir, and
// anything they had planted inside kept its own permissions. Now, as the
// PowerShell installer's lockdown does:
//
//  1. a reparse point or anything but a plain directory is refused;
//  2. what a non-administrator could have planted is noted BEFORE ownership
//     changes hands: every entry, the directory included, whose owner is not
//     SYSTEM, Administrators or TrustedInstaller (or cannot be read), and
//     every reparse point;
//  3. the directory is owned by Administrators and given the agent's
//     protected DACL; when its owner was someone else, or its DACL let a
//     non-administrator write into it, every entry kept below is re-locked
//     the same way. Each change is made through a handle opened on the entry
//     itself (never a link's target) with SetKernelObjectSecurity, which
//     propagates nothing, so no inheritance walk can be led elsewhere;
//  4. a directory someone else owned is emptied (none of it is kept);
//     otherwise only the planted entries go — a link itself, never its
//     target;
//  5. the result is read back: an owner that is not trusted, or a DACL that is
//     not exactly the agent's, is an error and nothing uses the directory.
//
// A directory that is already exactly the agent's is left alone without a
// walk, so the heartbeat does not pay for this on every run. A new directory
// is created with the agent's DACL from the start (CreateDirectory with a
// security descriptor), so nothing can be planted between creating it and
// locking it.
func (w *winPlatform) SecureDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a plain directory; refusing to use it", dir)
		}
		attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(dir))
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%s is a reparse point; refusing to use it", dir)
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return err
		}
		if err := createLockedDir(dir); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
		return w.SecureDir(dir) // checked like any existing directory
	default:
		return err
	}
	if top, err := fsguard.Read(dir); err == nil && fsguard.Locked(top) {
		return nil
	}
	return reclaimDir(dir)
}

func lockedSD() (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	sd, err := windows.SecurityDescriptorFromString(secureSDDL)
	if err != nil {
		return nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, err
	}
	return sd, dacl, nil
}

func createLockedDir(dir string) error {
	sd, _, err := lockedSD()
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateDirectory(p, sa)
}

// enableOwnerPrivileges turns on, for this process, the privileges SYSTEM
// and an elevated administrator hold that let them read, take and re-lock an
// object whose DACL shuts them out (with FILE_FLAG_BACKUP_SEMANTICS). Best
// effort: without them a step fails and SecureDir reports it.
func enableOwnerPrivileges() {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return
	}
	defer tok.Close()
	for _, name := range []string{"SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege"} {
		var luid windows.LUID
		if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid) != nil {
			continue
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	}
}

// The descriptors SecureDir writes. Owner Administrators; SYSTEM and
// Administrators only, protected. A folder's grant is inheritable.
const (
	lockedDirSDDL  = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	lockedFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// openNoFollow opens p itself — a link or junction is opened, never what it
// points at — for reading and rewriting its security only.
func openNoFollow(p string) (windows.Handle, *windows.ByHandleFileInformation, error) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, nil, err
	}
	h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, nil, err
	}
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		windows.CloseHandle(h)
		return 0, nil, err
	}
	return h, &bi, nil
}

// lock writes a locked descriptor through the handle. SetKernelObjectSecurity
// is the native call: it changes this one object and propagates nothing, so
// no inheritance walk can follow a planted junction somewhere else.
func lock(h windows.Handle, isDir, owner bool) error {
	sddl := lockedFileSDDL
	if isDir {
		sddl = lockedDirSDDL
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetKernelObjectSecurity(h, info, sd)
}

func readSD(h windows.Handle, p string) fsguard.Object {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fsguard.Object{Path: p}
	}
	o, _ := fsguard.FromSD(p, sd)
	return o
}

// maxReclaim bounds the walk: the agent's directories hold tens of files.
const maxReclaim = 20000

func reclaimDir(dir string) error {
	enableOwnerPrivileges()
	h, bi, err := openNoFollow(dir)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	if bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return fmt.Errorf("%s is a reparse point; refusing to use it", dir)
	}
	top := readSD(h, dir)
	// Someone else's directory may hold anything: none of it is kept. One
	// whose DACL let a non-administrator write into it may hold changed
	// files: everything kept is re-locked. Decided before anything changes.
	foreign := fsguard.Planted(top.Owner, false)
	relockChildren := foreign || fsguard.GrantsWrite(top)
	err = lock(h, true, true)
	windows.CloseHandle(h)
	if err != nil {
		return fmt.Errorf("locking %s: %w", dir, err)
	}
	var planted []string
	n := 0
	var walk func(d string) error
	walk = func(d string) error {
		ents, err := os.ReadDir(d)
		if err != nil {
			return fmt.Errorf("reading %s: %w", d, err)
		}
		for _, e := range ents {
			if n++; n > maxReclaim {
				return fmt.Errorf("%s holds more than %d entries; refusing to use it", dir, maxReclaim)
			}
			p := filepath.Join(d, e.Name())
			ch, cbi, err := openNoFollow(p)
			if err != nil {
				return fmt.Errorf("opening %s: %w", p, err)
			}
			reparse := cbi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
			isDir := cbi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			o := readSD(ch, p)
			bad := foreign || fsguard.Planted(o.Owner, reparse)
			var lerr error
			switch {
			case reparse:
				// Never touched and never entered: it goes below, as a link.
			case bad:
				// Taken so that it, and what is in it, can be removed
				// whatever DACL its maker gave it.
				lerr = lock(ch, isDir, true)
			case relockChildren:
				lerr = lock(ch, isDir, false)
			}
			windows.CloseHandle(ch)
			if bad {
				planted = append(planted, p)
			}
			if lerr != nil && !bad {
				return fmt.Errorf("locking %s: %w", p, lerr)
			}
			if isDir && !reparse && lerr == nil {
				if err := walk(p); err != nil && !bad {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(dir); err != nil {
		return err
	}
	// Deepest first, so a planted folder's planted children go first.
	for i := len(planted) - 1; i >= 0; i-- {
		if err := removeNoFollow(planted[i]); err != nil {
			return fmt.Errorf("removing %s, which a non-administrator could have placed: %w", planted[i], err)
		}
	}
	// Read back: exactly the agent's, or nothing uses it.
	if after, err := fsguard.Read(dir); err != nil || !fsguard.Locked(after) {
		return fmt.Errorf("%s could not be restricted to SYSTEM and Administrators; refusing to use it", dir)
	}
	return nil
}

// removeNoFollow removes p: a link or junction itself (never what it points
// at), a file, or a folder with what is in it.
func removeNoFollow(p string) error {
	fi, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	a, aerr := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || (aerr == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0) {
		if fi.IsDir() || (aerr == nil && a&windows.FILE_ATTRIBUTE_DIRECTORY != 0) {
			return windows.RemoveDirectory(windows.StringToUTF16Ptr(p))
		}
		return os.Remove(p)
	}
	return os.RemoveAll(p)
}

// InstallAgent replaces dst even while dst is the running executable: Windows
// refuses to overwrite a running image but allows renaming it.
func (w *winPlatform) InstallAgent(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := w.SecureDir(filepath.Dir(dst)); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	if err := os.Rename(src, dst); err != nil {
		// different volume: copy, then remove the staged file
		in, err2 := os.Open(src)
		if err2 != nil {
			return err
		}
		defer in.Close()
		out, err2 := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err2 != nil {
			return err2
		}
		if _, err2 = io.Copy(out, in); err2 != nil {
			out.Close()
			return err2
		}
		out.Close()
		os.Remove(src)
	}
	// Best effort: earlier renamed copies that are no longer running.
	if olds, _ := filepath.Glob(dst + ".old-*"); len(olds) > 0 {
		for _, o := range olds {
			_ = os.Remove(o)
		}
	}
	return nil
}

func (w *winPlatform) RunAgent(exe string, args []string) (int, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- an absolute or fixed program with an argument array and no shell; each site is held by its invariant section (0.187)
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	return exitCode(cmd.Run())
}

func (w *winPlatform) RunInstaller(script, params string) (int, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- an absolute or fixed program with an argument array and no shell; each site is held by its invariant section (0.187)
	cmd := exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", script, "-ParamsFile", params)
	cmd.Stdout, cmd.Stderr = w.out(), w.out()
	// 0.37.3: never wait on a RustDesk process that inherited the output pipe.
	return agent.RunInstallerCmd(cmd)
}

func powershell() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, `System32\WindowsPowerShell\v1.0\powershell.exe`)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "powershell.exe"
}

func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 1, err
}

// Operator (0.219, §214, agent.LocalOperator): who runs this process, for
// `repin`. Elevated from the process token; SYSTEM is the LocalSystem SID.
func (w *winPlatform) Operator() (string, bool, bool, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", false, false, err
	}
	system := u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
	name := ""
	if acct, dom, _, err := u.User.Sid.LookupAccount(""); err == nil {
		name = acct
		if dom != "" {
			name = dom + `\` + acct
		}
	}
	return name, tok.IsElevated(), system, nil
}

func (w *winPlatform) SelfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

var verRE = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)

// RustdeskVersion reads FileVersion through PowerShell, the same way the
// heartbeat does, so the two never disagree about what is installed.
func (w *winPlatform) RustdeskVersion() string {
	exe := installedRustdeskExe()
	if _, err := os.Stat(exe); err != nil {
		return ""
	}
	// 0.325.1 (§348): bounded; the version read sits on the install and update path.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- an absolute or fixed program with an argument array and no shell; each site is held by its invariant section (0.187)
	out, err := exec.CommandContext(ctx, powershell(), "-NoProfile", "-NonInteractive", "-Command",
		"(Get-Item -LiteralPath '"+strings.ReplaceAll(exe, "'", "''")+"').VersionInfo.FileVersion").Output()
	if err != nil {
		return ""
	}
	if m := verRE.FindStringSubmatch(string(out)); m != nil {
		return m[1]
	}
	return ""
}

// PriorRelay reads what a legacy install configured: the host from
// heartbeat.dat and the key from the RustDesk service profile's config.
func (w *winPlatform) PriorRelay() (string, string) {
	var host, key string
	if raw, err := os.ReadFile(filepath.Join(w.paths.StateDir, "heartbeat.dat")); err == nil {
		raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
		var st struct {
			Host string `json:"host"`
		}
		if json.Unmarshal(raw, &st) == nil && agent.ValidHost(st.Host) {
			host = st.Host
		}
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	for _, p := range []string{
		filepath.Join(root, `ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml`),
		filepath.Join(root, `System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml`),
	} {
		if k := tomlKey(p); k != "" {
			key = k
			break
		}
	}
	return host, key
}

var tomlKeyRE = regexp.MustCompile(`^\s*key\s*=\s*['"]([A-Za-z0-9+/=]{16,520})['"]\s*$`)

func tomlKey(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m := tomlKeyRE.FindStringSubmatch(sc.Text()); m != nil {
			return m[1]
		}
	}
	return ""
}

func openLog(p agent.Paths) *os.File {
	dir := filepath.Join(p.StateDir, "Logs")
	_ = os.MkdirAll(dir, 0o700)
	f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		f, _ = os.Open(os.DevNull)
	}
	fmt.Fprintf(f, "\n=== %s %v\n", time.Now().UTC().Format(time.RFC3339), os.Args[1:])
	return f
}

// traySDDL is the tray's directory (0.36): SYSTEM and Administrators full,
// signed-in users read and execute (0x1200a9, FILE_GENERIC_READ |
// FILE_GENERIC_EXECUTE) and nothing more — the tray runs as them, so they
// must be able to run it, and must not be able to replace it.
const traySDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// InstallTray places the verified tray at dst (InstallDir\tray), in a
// directory with traySDDL, coping with a running tray as InstallAgent does.
func (w *winPlatform) InstallTray(src, dst string) error {
	dir := filepath.Dir(dst)
	if err := w.SecureDir(dir); err != nil { // creates it, refuses a reparse point
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(traySDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	in.Close()
	os.Remove(src)
	if olds, _ := filepath.Glob(dst + ".old-*"); len(olds) > 0 {
		for _, o := range olds {
			_ = os.Remove(o)
		}
	}
	return nil
}
