package main

// Application control (0.269, §272, windows.applocker.apply / .enforce):
// -applocker STATE.json is a simulated AppLocker policy store, read before
// and written back after:
//
//	{
//	  "local": "<AppLockerPolicy Version=\"1\" />",  the local policy (Get-AppLockerPolicy -Local -Xml)
//	  "effective": "...",       optional: the effective policy, when a GPO adds to it ("" = the local one)
//	  "mdm": "Grouping1",       optional: an MDM grouping (the AppLocker CSP holds a policy)
//	  "domainGpos": ["..."],    optional: domain GPOs carrying the AppLocker extension
//	  "failSet": true,          optional: Set-AppLockerPolicy refuses the plan's policy (putting back works)
//	  "drift": true,            optional: what is kept is not what was given (read-back differs)
//	  "unreadable": true,       optional: every read fails
//	  "calls": []               every Set-AppLockerPolicy, appended ("set FILE")
//	}
//
// A policy that is set is stored as Windows writes it back: a declaration and
// the collections it does not configure as empty NotConfigured elements. The
// Application Identity service is -scm's "AppIDSvc" (add it to the state).
// The policy itself is delivered with -script FILE (base64), the courier the
// heartbeat uses beside the envelope. Get-/Set-AppLockerPolicy and the
// registry and folder reads (applocker_windows.go) are not exercised here.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type appLockerState struct {
	Local      string   `json:"local"`
	Effective  string   `json:"effective,omitempty"`
	MDM        string   `json:"mdm,omitempty"`
	DomainGPOs []string `json:"domainGpos,omitempty"`
	FailSet    bool     `json:"failSet,omitempty"`
	Drift      bool     `json:"drift,omitempty"`
	Unreadable bool     `json:"unreadable,omitempty"`
	Calls      []string `json:"calls"`
}

type simAppLocker struct{ st *appLockerState }

func loadAppLocker(path string) (*appLockerState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	st := &appLockerState{}
	return st, json.Unmarshal(b, st)
}

func saveAppLocker(path string, st *appLockerState) {
	b, _ := json.Marshal(st)
	_ = os.WriteFile(path, b, 0o600)
}

var errALRead = errors.New("Get-AppLockerPolicy : Access is denied.")

func (s simAppLocker) MDMPolicy() (bool, string, error) {
	if s.st.Unreadable {
		return false, "", errALRead
	}
	return s.st.MDM != "", s.st.MDM, nil
}
func (s simAppLocker) DomainGPOs() ([]string, error) {
	if s.st.Unreadable {
		return nil, errALRead
	}
	return s.st.DomainGPOs, nil
}
func (s simAppLocker) LocalPolicy() ([]byte, error) {
	if s.st.Unreadable {
		return nil, errALRead
	}
	return []byte(s.st.Local), nil
}
func (s simAppLocker) EffectivePolicy() ([]byte, error) {
	if s.st.Unreadable {
		return nil, errALRead
	}
	if s.st.Effective != "" {
		return []byte(s.st.Effective), nil
	}
	return []byte(s.st.Local), nil
}
func (s simAppLocker) SetLocalPolicy(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	prev := strings.HasSuffix(path, ".previous.xml")
	s.st.Calls = append(s.st.Calls, "set "+filepath.Base(path))
	if s.st.FailSet && !prev {
		return errors.New("Set-AppLockerPolicy : The policy is not valid.")
	}
	x := string(b)
	if s.st.Drift && !prev {
		x = strings.Replace(x, "AuditOnly", "NotConfigured", 1)
	}
	s.st.Local = asWindowsWrites(x)
	return nil
}

func asWindowsWrites(x string) string {
	var extra strings.Builder
	for _, c := range []string{"Exe", "Msi", "Script", "Dll", "Appx"} {
		if !strings.Contains(x, `Type="`+c+`"`) {
			extra.WriteString(`<RuleCollection Type="` + c + `" EnforcementMode="NotConfigured" />`)
		}
	}
	if !strings.Contains(x, "</AppLockerPolicy>") {
		x = strings.TrimSuffix(strings.TrimSpace(x), "/>") + "></AppLockerPolicy>"
	}
	x = strings.Replace(x, "</AppLockerPolicy>", extra.String()+"</AppLockerPolicy>", 1)
	return `<?xml version="1.0" encoding="utf-8"?>` + "\r\n" + x
}
