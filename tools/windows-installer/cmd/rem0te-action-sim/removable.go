package main

// Removable storage (0.267, §270, windows.storage.removable): -removable
// STATE.json is a simulated registry for the Removable Storage Access policy,
// read before and written back after. "values" maps "SUB|NAME" (SUB is ""
// for the policy key itself, or a class GUID) to a REG_DWORD; "other" lists
// values present but not a REG_DWORD. "mdm" names the MDM's settings, and
// "localGpo" the local Group Policy object's entries (key and value name),
// which are built into a real Registry.pol the agent's parser reads. Every
// write is appended to "calls" ("set=N SUB|NAME", "delete SUB|NAME"), so a
// refusal can be shown to have written nothing. failWrite makes the Nth
// write fail; readBackFails makes every read fail once something was
// written; noEffect makes writes not hold. The Windows registry and the real
// Registry.pol (removable_storage_windows.go) are not exercised here.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type removableState struct {
	Values        map[string]uint32 `json:"values"`
	Other         []string          `json:"other,omitempty"`
	MDM           []string          `json:"mdm,omitempty"`
	MDMFails      bool              `json:"mdmFails,omitempty"`
	LocalGPO      []action.PolEntry `json:"localGpo,omitempty"`
	FailWrite     int               `json:"failWrite,omitempty"`
	ReadBackFails bool              `json:"readBackFails,omitempty"`
	NoEffect      bool              `json:"noEffect,omitempty"`
	Calls         []string          `json:"calls"`
}

type simRemovable struct{ st *removableState }

func loadRemovable(path string) (*removableState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	st := &removableState{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Values == nil {
		st.Values = map[string]uint32{}
	}
	return st, nil
}

func saveRemovable(path string, st *removableState) {
	b, _ := json.Marshal(st)
	_ = os.WriteFile(path, b, 0o600)
}

func (s simRemovable) Read(sub, name string) (bool, bool, uint32, error) {
	if _, err := action.StoragePolicyPath(sub, name); err != nil {
		return false, false, 0, err
	}
	if s.st.ReadBackFails && len(s.st.Calls) > 0 {
		return false, false, 0, errors.New("Access is denied.")
	}
	k := sub + "|" + name
	for _, o := range s.st.Other {
		if o == k {
			return true, false, 0, nil
		}
	}
	v, ok := s.st.Values[k]
	return ok, ok, v, nil
}

func (s simRemovable) write(sub, name, what string, f func()) error {
	if _, err := action.StoragePolicyPath(sub, name); err != nil || sub == "" {
		return fmt.Errorf("not a value this action writes")
	}
	s.st.Calls = append(s.st.Calls, what+" "+sub+"|"+name)
	if s.st.FailWrite > 0 && len(s.st.Calls) == s.st.FailWrite {
		return errors.New("Access is denied.")
	}
	if !s.st.NoEffect {
		f()
	}
	return nil
}

func (s simRemovable) Set(sub, name string, v uint32) error {
	return s.write(sub, name, fmt.Sprintf("set=%d", v), func() { s.st.Values[sub+"|"+name] = v })
}

func (s simRemovable) Delete(sub, name string) error {
	return s.write(sub, name, "delete", func() { delete(s.st.Values, sub+"|"+name) })
}

func (s simRemovable) MDMSettings() ([]string, error) {
	if s.st.MDMFails {
		return nil, errors.New("Access is denied.")
	}
	return s.st.MDM, nil
}

func (s simRemovable) LocalGPO() ([]byte, error) {
	if len(s.st.LocalGPO) == 0 {
		return nil, nil
	}
	return action.BuildRegistryPol(s.st.LocalGPO), nil
}
