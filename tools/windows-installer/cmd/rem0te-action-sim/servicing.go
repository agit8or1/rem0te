package main

// Uninstalling an installed update (0.252, §253, windows.update.uninstall):
// -servicing STATE.json is a simulated Windows servicing stack, read before
// and written back after. Its packages are what DISM would list (identity,
// state, releaseType) and what each manifest says (kb, permanent; or
// manifestUnreadable). The agent's real decision code reads them through
// the table text and .mum XML the Windows agent reads, and every removal it
// asks for is appended to "calls" ("remove IDENTITY"), so a refusal can be
// shown to have called nothing. What a removal does is set by the state:
// exitCode (0, 3010, or a failure), noEffect (still installed), pending
// (left "Uninstall Pending"), listFailsAfterRemove (the list afterwards
// cannot be read). System32's dism.exe and the servicing folder
// (update_uninstall_windows.go) are not exercised here.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type simPackage struct {
	Identity           string `json:"identity"`
	State              string `json:"state"`
	ReleaseType        string `json:"releaseType"`
	KB                 string `json:"kb,omitempty"`
	Permanent          bool   `json:"permanent,omitempty"`
	ManifestUnreadable bool   `json:"manifestUnreadable,omitempty"`
}

type servicingState struct {
	Packages             []simPackage `json:"packages"`
	ExitCode             int          `json:"exitCode,omitempty"`
	NoEffect             bool         `json:"noEffect,omitempty"`
	Pending              bool         `json:"pending,omitempty"`
	ListFails            bool         `json:"listFails,omitempty"`
	ListFailsAfterRemove bool         `json:"listFailsAfterRemove,omitempty"`
	Calls                []string     `json:"calls"`
	removed              bool
}

type simServicing struct{ st *servicingState }

func loadServicing(path string) (*servicingState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	st := &servicingState{}
	return st, json.Unmarshal(b, st)
}

func saveServicing(path string, st *servicingState) {
	b, _ := json.Marshal(st)
	_ = os.WriteFile(path, b, 0o600)
}

func (s simServicing) PackageTable() ([]byte, error) {
	if s.st.ListFails || (s.st.removed && s.st.ListFailsAfterRemove) {
		return nil, errors.New("Error: 1726 The remote procedure call failed.")
	}
	var b strings.Builder
	b.WriteString("Deployment Image Servicing and Management tool\r\nVersion: 10.0.26100.1\r\n\r\nPackages listing:\r\n\r\n")
	b.WriteString("Package Identity | State | Release Type | Install Time\r\n---------------- | ----- | ------------ | ------------\r\n")
	for _, p := range s.st.Packages {
		fmt.Fprintf(&b, "%s | %s | %s | 1/14/2026 9:12 AM\r\n", p.Identity, p.State, p.ReleaseType)
	}
	b.WriteString("\r\nThe operation completed successfully.\r\n")
	return []byte(b.String()), nil
}

func (s simServicing) Manifest(identity string, max int) ([]byte, error) {
	for _, p := range s.st.Packages {
		if p.Identity != identity {
			continue
		}
		if p.ManifestUnreadable {
			return nil, errors.New("Access is denied.")
		}
		perm := ""
		if p.Permanent {
			perm = ` permanence="permanent"`
		}
		doc := `<?xml version="1.0" encoding="utf-8"?><assembly xmlns="urn:schemas-microsoft-com:asm.v3" manifestVersion="1.0"` + perm + `>` +
			`<package identifier="` + p.KB + `" releaseType="` + p.ReleaseType + `" restart="possible"></package></assembly>`
		if len(doc) > max {
			doc = doc[:max]
		}
		return []byte(doc), nil
	}
	return nil, errors.New("The system cannot find the file specified.")
}

func (s simServicing) RemovePackage(identity string, _ time.Duration) (int, []byte, error) {
	s.st.Calls = append(s.st.Calls, "remove "+identity)
	s.st.removed = true
	code := s.st.ExitCode
	if s.st.NoEffect || (code != 0 && code != 3010) {
		return code, []byte("Error: 0x800f0825\r\nThe package could not be uninstalled."), nil
	}
	for i := range s.st.Packages {
		if s.st.Packages[i].Identity == identity {
			if s.st.Pending || code == 3010 {
				s.st.Packages[i].State = "Uninstall Pending"
			} else {
				s.st.Packages = append(s.st.Packages[:i], s.st.Packages[i+1:]...)
			}
			break
		}
	}
	return code, nil, nil
}
