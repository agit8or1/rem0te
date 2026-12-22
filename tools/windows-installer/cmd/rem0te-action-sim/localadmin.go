package main

// Local administrator passwords (0.268, §271, windows.localadmin.rotate):
// -localadmin STATE.json is a simulated computer for the action: the Windows
// LAPS policy roots and legacy LAPS's AdmPwdEnabled ("laps"), the local
// accounts ("accounts": whether each is an administrator, disabled or the
// built-in one, and the SHA-256 of its password, never the password), and
// what a logon check answers ("logon": verified, restricted, rejected or
// error). lapsFails, accountFails, setFails and createFails make that call
// fail. Every change is appended to "calls" ("set NAME", "create NAME"), so
// a refusal can be shown to have changed nothing. netapi32 and LogonUserW
// (localadmin_windows.go) are not exercised here.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type simRoot struct {
	Exists          bool    `json:"exists"`
	Values          int     `json:"values"`
	BackupDirectory *uint32 `json:"backupDirectory,omitempty"`
	AccountName     string  `json:"accountName,omitempty"`
}

type simAccount struct {
	Admin    bool   `json:"admin"`
	Disabled bool   `json:"disabled,omitempty"`
	BuiltIn  bool   `json:"builtIn,omitempty"`
	PwSHA256 string `json:"pwSha256,omitempty"`
}

type localAdminState struct {
	Laps struct {
		CSP    simRoot `json:"csp"`
		GPO    simRoot `json:"gpo"`
		Local  simRoot `json:"local"`
		Legacy *uint32 `json:"legacy,omitempty"`
	} `json:"laps"`
	LapsFails    bool                   `json:"lapsFails,omitempty"`
	Accounts     map[string]*simAccount `json:"accounts"`
	AccountFails bool                   `json:"accountFails,omitempty"`
	SetFails     bool                   `json:"setFails,omitempty"`
	CreateFails  bool                   `json:"createFails,omitempty"`
	Logon        string                 `json:"logon,omitempty"`
	Calls        []string               `json:"calls"`
}

type simLocalAdmin struct{ st *localAdminState }

func loadLocalAdmin(path string) (*localAdminState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	st := &localAdminState{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Accounts == nil {
		st.Accounts = map[string]*simAccount{}
	}
	return st, nil
}

func saveLocalAdmin(path string, st *localAdminState) {
	b, _ := json.Marshal(st)
	_ = os.WriteFile(path, b, 0o600)
}

func pwHash(pw string) string { s := sha256.Sum256([]byte(pw)); return hex.EncodeToString(s[:]) }

func (r simRoot) root() action.LapsRoot {
	out := action.LapsRoot{Exists: r.Exists, Values: r.Values, AccountName: r.AccountName}
	if r.BackupDirectory != nil {
		out.BackupDirectory = action.RegDword{Present: true, Value: *r.BackupDirectory}
	}
	return out
}

func (s simLocalAdmin) Laps() (action.LapsReading, error) {
	if s.st.LapsFails {
		return action.LapsReading{}, errors.New("Access is denied.")
	}
	l := s.st.Laps
	out := action.LapsReading{CSP: l.CSP.root(), GPO: l.GPO.root(), Local: l.Local.root()}
	if l.Legacy != nil {
		out.LegacyExists, out.LegacyEnabled = true, action.RegDword{Present: true, Value: *l.Legacy}
	}
	return out, nil
}

func (s simLocalAdmin) Account(name string) (action.AccountInfo, error) {
	if s.st.AccountFails {
		return action.AccountInfo{}, errors.New("Access is denied.")
	}
	a, ok := s.st.Accounts[name]
	if !ok {
		return action.AccountInfo{}, nil
	}
	return action.AccountInfo{Exists: true, Administrator: a.Admin, Disabled: a.Disabled, BuiltIn: a.BuiltIn}, nil
}

func (s simLocalAdmin) Create(name, pw string) error {
	s.st.Calls = append(s.st.Calls, "create "+name)
	if s.st.CreateFails {
		return errors.New("The password does not meet the password policy requirements.")
	}
	s.st.Accounts[name] = &simAccount{Admin: true, PwSHA256: pwHash(pw)}
	return nil
}

func (s simLocalAdmin) SetPassword(name, pw string) error {
	s.st.Calls = append(s.st.Calls, "set "+name)
	if s.st.SetFails {
		return errors.New("Access is denied.")
	}
	a, ok := s.st.Accounts[name]
	if !ok {
		return errors.New("The user name could not be found.")
	}
	a.PwSHA256 = pwHash(pw)
	return nil
}

func (s simLocalAdmin) VerifyLogon(name, pw string) (string, string, error) {
	switch s.st.Logon {
	case "error":
		return "", "", errors.New("The RPC server is unavailable.")
	case "rejected":
		return action.LogonRejected, "The user name or password is incorrect.", nil
	}
	a, ok := s.st.Accounts[name]
	if !ok || a.PwSHA256 != pwHash(pw) {
		return action.LogonRejected, "The user name or password is incorrect.", nil
	}
	if s.st.Logon == "restricted" || a.Disabled {
		return action.LogonRestricted, "This user can't sign in because this account is currently disabled.", nil
	}
	return action.LogonVerified, "", nil
}
