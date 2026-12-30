//go:build windows

package main

// Local administrator passwords for the signed agent (0.268,
// windows.localadmin.rotate@1, §271): the Windows LAPS and legacy LAPS
// policy roots (read only), one local account and its Administrators
// membership, setting its password, creating it, and a network logon check.
// Every decision — what is refused, what is generated and encrypted, what
// counts as verified — is in internal/action/localadmin.go; this file only
// calls Windows. It starts no process, and the password it is handed is
// passed to Windows and nowhere else: never logged, never in an error.
//
// This has not run on a real Windows computer. The tests and the simulator
// exercise the decisions against a fake; the lab workflow's dry run
// (TestLabLocalAdminDryRun) reads the LAPS roots and the Administrators
// group on a disposable runner and changes nothing.

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type winLocalAdmin struct{}

var (
	modNetapi32                 = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserSetInfo          = modNetapi32.NewProc("NetUserSetInfo")
	procNetUserAdd              = modNetapi32.NewProc("NetUserAdd")
	procNetUserDel              = modNetapi32.NewProc("NetUserDel")
	procNetUserGetLocalGroups   = modNetapi32.NewProc("NetUserGetLocalGroups")
	procNetLocalGroupAddMembers = modNetapi32.NewProc("NetLocalGroupAddMembers")
	procLogonUserW              = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
)

// The Windows LAPS policy roots, in Windows' order of precedence, and
// legacy Microsoft LAPS's policy key. Read in the 64-bit view.
const (
	lapsCSPKey    = `SOFTWARE\Microsoft\Policies\LAPS`
	lapsGPOKey    = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`
	lapsLocalKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config`
	lapsLegacyKey = `SOFTWARE\Policies\Microsoft Services\AdmPwd`
)

const (
	nerrUserNotFound       = 2221
	ucUserPriv             = 1 // USER_PRIV_USER: NetUserAdd's only allowed privilege level
	ufScript               = 0x0001
	ufAccountDisable       = 0x0002
	ufDontExpirePasswd     = 0x10000
	lgIncludeIndirect      = 0x0001
	logon32LogonNetwork    = 3
	logon32ProviderDefault = 0
	maxPreferredLength     = 0xFFFFFFFF
)

type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

type userInfo1003 struct{ Password *uint16 }
type localGroupMembersInfo3 struct{ DomainAndName *uint16 }
type localGroupUsersInfo0 struct{ Name *uint16 }

func readRoot(path string, account bool) (action.LapsRoot, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return action.LapsRoot{}, nil
	}
	if err != nil {
		return action.LapsRoot{}, err
	}
	defer k.Close()
	r := action.LapsRoot{Exists: true}
	st, err := k.Stat()
	if err != nil {
		return action.LapsRoot{}, err
	}
	r.Values = int(st.ValueCount)
	name := "BackupDirectory"
	if !account {
		name = "AdmPwdEnabled"
	}
	v, typ, err := k.GetIntegerValue(name)
	switch {
	case errors.Is(err, registry.ErrNotExist):
	case err != nil:
		return action.LapsRoot{}, err
	case typ != registry.DWORD:
		return action.LapsRoot{}, errors.New(name + " is not a DWORD")
	default:
		r.BackupDirectory = action.RegDword{Present: true, Value: uint32(v)}
	}
	if account {
		if s, _, err := k.GetStringValue("AdministratorAccountName"); err == nil {
			r.AccountName = s
		}
	}
	return r, nil
}

func (winLocalAdmin) Laps() (action.LapsReading, error) {
	var out action.LapsReading
	var err error
	if out.CSP, err = readRoot(lapsCSPKey, true); err != nil {
		return out, err
	}
	if out.GPO, err = readRoot(lapsGPOKey, true); err != nil {
		return out, err
	}
	if out.Local, err = readRoot(lapsLocalKey, true); err != nil {
		return out, err
	}
	legacy, err := readRoot(lapsLegacyKey, false)
	if err != nil {
		return out, err
	}
	out.LegacyExists, out.LegacyEnabled = legacy.Exists, legacy.BackupDirectory
	return out, nil
}

// administratorsName is the local Administrators group's name in this
// computer's language, from its well-known SID (S-1-5-32-544).
func administratorsName() (string, error) {
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return "", err
	}
	name, _, _, err := sid.LookupAccount("")
	return name, err
}

func (winLocalAdmin) Account(name string) (action.AccountInfo, error) {
	if !action.LocalAdminAccountRE.MatchString(name) {
		return action.AccountInfo{}, errors.New("not an account name this action reads")
	}
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return action.AccountInfo{}, err
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, u, 1, &buf); err != nil {
		if errors.Is(err, syscall.Errno(nerrUserNotFound)) {
			return action.AccountInfo{}, nil
		}
		return action.AccountInfo{}, err
	}
	info := (*userInfo1)(unsafe.Pointer(buf))
	out := action.AccountInfo{Exists: true, Disabled: info.Flags&ufAccountDisable != 0}
	windows.NetApiBufferFree(buf)
	// RID 500 is the built-in Administrator.
	host, _ := windows.ComputerName()
	if sid, _, _, err := windows.LookupSID("", host+`\`+name); err == nil && sid.SubAuthorityCount() > 0 {
		out.BuiltIn = sid.SubAuthority(uint32(sid.SubAuthorityCount())-1) == 500
	}
	admins, err := administratorsName()
	if err != nil {
		return action.AccountInfo{}, err
	}
	var groups *byte
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(u)), 0, lgIncludeIndirect, uintptr(unsafe.Pointer(&groups)), maxPreferredLength, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if r != 0 {
		return action.AccountInfo{}, syscall.Errno(r)
	}
	defer windows.NetApiBufferFree(groups)
	list := unsafe.Slice((*localGroupUsersInfo0)(unsafe.Pointer(groups)), read)
	for _, g := range list {
		if strings.EqualFold(windows.UTF16PtrToString(g.Name), admins) {
			out.Administrator = true
		}
	}
	return out, nil
}

func (winLocalAdmin) SetPassword(name, password string) error {
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	p, err := windows.UTF16FromString(password)
	if err != nil {
		return errors.New("the password could not be passed to Windows")
	}
	defer wipe16(p)
	info := userInfo1003{Password: &p[0]}
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(u)), 1003, uintptr(unsafe.Pointer(&info)), 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func (winLocalAdmin) Create(name, password string) error {
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	p, err := windows.UTF16FromString(password)
	if err != nil {
		return errors.New("the password could not be passed to Windows")
	}
	defer wipe16(p)
	comment, _ := windows.UTF16PtrFromString("Managed by Rem0te (local administrator password rotation)")
	info := userInfo1{Name: u, Password: &p[0], Priv: ucUserPriv, Comment: comment, Flags: ufScript | ufDontExpirePasswd}
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), 0); r != 0 {
		return syscall.Errno(r)
	}
	admins, err := administratorsName()
	if err == nil {
		g, _ := windows.UTF16PtrFromString(admins)
		member := localGroupMembersInfo3{DomainAndName: u}
		if r, _, _ := procNetLocalGroupAddMembers.Call(0, uintptr(unsafe.Pointer(g)), 3, uintptr(unsafe.Pointer(&member)), 1); r != 0 {
			err = syscall.Errno(r)
		}
	}
	if err != nil {
		// Never leave a non-administrator account with an escrowed password behind.
		procNetUserDel.Call(0, uintptr(unsafe.Pointer(u)))
		return err
	}
	return nil
}

// VerifyLogon: LogonUserW with LOGON32_LOGON_NETWORK, which checks the
// password without opening an interactive session or loading a profile;
// the token is closed at once. Errors Windows returns only after the
// password was accepted are a restriction, not a rejection.
func (winLocalAdmin) VerifyLogon(name, password string) (string, string, error) {
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", "", err
	}
	dot, _ := windows.UTF16PtrFromString(".")
	p, err := windows.UTF16FromString(password)
	if err != nil {
		return "", "", errors.New("the password could not be passed to Windows")
	}
	defer wipe16(p)
	var token windows.Token
	r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])), logon32LogonNetwork, logon32ProviderDefault, uintptr(unsafe.Pointer(&token)))
	if r != 0 {
		token.Close()
		return action.LogonVerified, "", nil
	}
	errno, _ := e.(syscall.Errno)
	switch errno {
	case windows.ERROR_LOGON_FAILURE:
		return action.LogonRejected, "the user name or password is incorrect", nil
	case windows.ERROR_ACCOUNT_DISABLED, windows.ERROR_LOGON_TYPE_NOT_GRANTED, windows.ERROR_ACCOUNT_RESTRICTION,
		windows.ERROR_INVALID_LOGON_HOURS, windows.ERROR_INVALID_WORKSTATION, windows.ERROR_PASSWORD_EXPIRED, windows.ERROR_PASSWORD_MUST_CHANGE:
		return action.LogonRestricted, errno.Error(), nil
	}
	return "", "", errno
}

func wipe16(p []uint16) {
	for i := range p {
		p[i] = 0
	}
}
