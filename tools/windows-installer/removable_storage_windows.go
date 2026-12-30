//go:build windows

package main

// Removable storage for the signed agent (0.267, windows.storage.removable@1,
// §270): the Removable Storage Access policy values, what an MDM holds for
// removable storage, and the local Group Policy object's Registry.pol.
// Every decision — what is refused, what is written, what counts as applied
// — is in internal/action/removablestorage.go; this file only reads and
// writes the registry values internal/action.StoragePolicyPath allows, in
// the 64-bit view, and starts no process.
//
// This has not run on a real Windows computer. The tests and the simulator
// exercise the decisions against a simulated registry; the lab workflow's
// dry run (TestLabRemovableStorageDryRun) reads the real values and writes
// nothing.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type winRemovableStorage struct{}

// The MDM's removable-storage settings, read only: the Storage area's
// deny-write value, and anything the ADMX-backed RemovableStorage area holds.
const (
	mdmStorageKey = `SOFTWARE\Microsoft\PolicyManager\current\device\Storage`
	mdmStorageVal = "RemovableDiskDenyWriteAccess"
	mdmAdmxKey    = `SOFTWARE\Microsoft\PolicyManager\current\device\ADMX_RemovableStorage`
)

func (winRemovableStorage) Read(sub, name string) (bool, bool, uint32, error) {
	path, err := action.StoragePolicyPath(sub, name)
	if err != nil {
		return false, false, 0, err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return false, false, 0, nil
	}
	if err != nil {
		return false, false, 0, err
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return false, false, 0, nil
	case errors.Is(err, registry.ErrUnexpectedType):
		return true, false, 0, nil
	case err != nil:
		return false, false, 0, err
	case typ != registry.DWORD:
		return true, false, 0, nil
	}
	return true, true, uint32(v), nil
}

func (winRemovableStorage) Set(sub, name string, value uint32) error {
	path, err := action.StoragePolicyPath(sub, name)
	if err != nil || sub == "" {
		return fmt.Errorf("not a value this action writes: %v", err)
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, value)
}

func (winRemovableStorage) Delete(sub, name string) error {
	path, err := action.StoragePolicyPath(sub, name)
	if err != nil || sub == "" {
		return fmt.Errorf("not a value this action writes: %v", err)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (winRemovableStorage) MDMSettings() ([]string, error) {
	var out []string
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, mdmStorageKey, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		_, _, verr := k.GetValue(mdmStorageVal, nil)
		k.Close()
		if verr == nil {
			out = append(out, "Storage/"+mdmStorageVal)
		} else if !errors.Is(verr, registry.ErrNotExist) {
			return nil, verr
		}
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, err
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, mdmAdmxKey, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		names, nerr := k.ReadValueNames(16)
		k.Close()
		if nerr != nil && !errors.Is(nerr, io.EOF) {
			return nil, nerr
		}
		for _, n := range names {
			out = append(out, "ADMX_RemovableStorage/"+n)
		}
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, err
	}
	return out, nil
}

// LocalGPO reads System32\GroupPolicy\Machine\Registry.pol, bounded.
func (winRemovableStorage) LocalGPO() ([]byte, error) {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(d, "GroupPolicy", "Machine", "Registry.pol"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, action.MaxRegistryPol+1))
	if err != nil {
		return nil, err
	}
	if len(b) > action.MaxRegistryPol {
		return nil, errors.New("Registry.pol is larger than this agent reads")
	}
	return b, nil
}
