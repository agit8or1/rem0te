package action

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

// fakeDisk: each category a directory under root (0.293, windows.disk.cleanup).
type fakeDisk struct {
	root string
	err  error
}

func (d fakeDisk) CleanupRoot(c string) (string, error) {
	if d.err != nil {
		return "", d.err
	}
	p := filepath.Join(d.root, c)
	if _, err := os.Stat(p); err != nil {
		return "", fs.ErrNotExist
	}
	return p, nil
}
func (d fakeDisk) FreeBytes() (uint64, error) { return 1 << 30, nil }

func writeAged(t *testing.T, p string, size int, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	at := now.Add(-age)
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestDiskCleanupParamsAreClosed(t *testing.T) {
	ok := []map[string]any{
		{"categories": []any{"temp"}},
		{"categories": []any{"temp", "windows_update_cache", "recycle_bin", "delivery_optimization"}},
		{"categories": []any{"recycle_bin", "delivery_optimization"}},
	}
	for _, p := range ok {
		if DiskCleanupCategories(p) == nil {
			t.Fatalf("%v should be accepted", p)
		}
	}
	bad := []map[string]any{
		{}, {"categories": []any{}}, {"categories": "temp"}, {"categories": []any{"Temp"}},
		{"categories": []any{"temp", "temp"}}, {"categories": []any{"recycle_bin", "temp"}},
		{"categories": []any{"documents"}}, {"categories": []any{"temp", "C:\\Users"}}, {"categories": []any{1}},
		{"categories": []any{"temp"}, "path": "C:\\"}, {"categories": []any{"temp"}, "olderThanDays": 0.0},
		{"categories": []any{"temp", "windows_update_cache", "recycle_bin", "delivery_optimization", "temp"}},
	}
	for _, p := range bad {
		if DiskCleanupCategories(p) != nil {
			t.Fatalf("%v must be refused", p)
		}
	}
	a := Lookup("windows.disk.cleanup", 1)
	if a == nil || a.Risk(1, 1) != "high" || a.MaxTargets != 1 || a.Linux || !a.Repeatable || a.Rollback.Kind != RollbackNone {
		t.Fatalf("catalog entry: %+v", a)
	}
}

func TestDiskCleanupRemovesOnlyOldFilesInTheChosenCategories(t *testing.T) {
	f := newFixture(t)
	f.p.state = "running"
	root := t.TempDir()
	writeAged(t, filepath.Join(root, "temp", "old.tmp"), 100, 30*24*time.Hour)
	writeAged(t, filepath.Join(root, "temp", "sub", "old2.tmp"), 50, 10*24*time.Hour)
	writeAged(t, filepath.Join(root, "temp", "new.tmp"), 70, time.Hour)
	writeAged(t, filepath.Join(root, "windows_update_cache", "abc", "x.cab"), 1000, time.Hour)
	sid := filepath.Join(root, "recycle_bin", "S-1-5-21-1")
	writeAged(t, filepath.Join(sid, "$IAB12CD.docx"), 10, 30*24*time.Hour)
	writeAged(t, filepath.Join(sid, "$RAB12CD.docx"), 400, 30*24*time.Hour)
	writeAged(t, filepath.Join(sid, "$IEF34GH.txt"), 10, time.Hour) // deleted an hour ago: kept
	writeAged(t, filepath.Join(sid, "$REF34GH.txt"), 20, time.Hour)
	writeAged(t, filepath.Join(sid, "desktop.ini"), 5, 300*24*time.Hour)
	writeAged(t, filepath.Join(root, "delivery_optimization", "c1"), 300, time.Hour)
	// Outside every category: never touched.
	docs := filepath.Join(root, "Users", "alice", "Documents", "report.docx")
	writeAged(t, docs, 10, 365*24*time.Hour)
	outside := filepath.Join(root, "elsewhere", "keep.dat")
	writeAged(t, outside, 10, 365*24*time.Hour)
	if runtime.GOOS != "windows" {
		// A link inside temp pointing outside: skipped, never followed.
		if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "temp", "link")); err != nil {
			t.Fatal(err)
		}
	}
	m := f.withMaint()
	o := f.opts()
	o.Maint, o.Disk = m, fakeDisk{root: root}
	r, err := Run(job, f.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp", "windows_update_cache", "recycle_bin", "delivery_optimization"}}), nil), o)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "succeeded", "")
	for _, gone := range []string{"temp/old.tmp", "temp/sub/old2.tmp", "temp/sub", "windows_update_cache/abc/x.cab", "windows_update_cache/abc", "recycle_bin/S-1-5-21-1/$IAB12CD.docx", "recycle_bin/S-1-5-21-1/$RAB12CD.docx", "delivery_optimization/c1"} {
		if exists(filepath.Join(root, gone)) {
			t.Fatalf("%s should be gone", gone)
		}
	}
	for _, kept := range []string{"temp/new.tmp", "recycle_bin/S-1-5-21-1/$IEF34GH.txt", "recycle_bin/S-1-5-21-1/$REF34GH.txt", "recycle_bin/S-1-5-21-1/desktop.ini", "temp", "windows_update_cache", "Users/alice/Documents/report.docx", "elsewhere/keep.dat"} {
		if !exists(filepath.Join(root, kept)) {
			t.Fatalf("%s must be kept", kept)
		}
	}
	if !reflect.DeepEqual(m.stops, []string{"wuauserv"}) || f.p.starts != 1 || r.Observed["windows_update_cache.serviceBefore"] != "running" || r.Observed["windows_update_cache.serviceAfter"] != "running" {
		t.Fatalf("the Windows Update service must be stopped and started again: stops %v starts %d %v", m.stops, f.p.starts, r.Observed)
	}
	if r.Observed["temp.files"] != "2" || r.Observed["temp.bytes"] != "150" || r.Observed["recycle_bin.files"] != "2" || r.Observed["windows_update_cache.bytes"] != "1000" || r.Observed["filesRemoved"] != "6" || r.Observed["freeBefore"] == "" || r.Observed["freeAfter"] == "" {
		t.Fatalf("observed %v", r.Observed)
	}
	// Replay: the journal answers.
	writeAged(t, filepath.Join(root, "temp", "old3.tmp"), 1, 30*24*time.Hour)
	r2, _ := Run(job, f.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp", "windows_update_cache", "recycle_bin", "delivery_optimization"}}), nil), o)
	if r2.Outcome != "succeeded" || !exists(filepath.Join(root, "temp", "old3.tmp")) || len(m.stops) != 1 {
		t.Fatalf("a re-delivered cleanup ran again: %+v", r2)
	}
}

func TestDiskCleanupLeavesTheUpdateCacheWhenTheServiceWillNotStop(t *testing.T) {
	f := newFixture(t)
	f.p.state = "running"
	root := t.TempDir()
	writeAged(t, filepath.Join(root, "windows_update_cache", "x.cab"), 10, time.Hour)
	m := f.withMaint()
	m.stopErr = errors.New("access denied")
	o := f.opts()
	o.Maint, o.Disk = m, fakeDisk{root: root}
	r, _ := Run(job, f.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"windows_update_cache"}}), nil), o)
	expect(t, r, "failed", "category_failed")
	if !exists(filepath.Join(root, "windows_update_cache", "x.cab")) || f.p.starts != 0 || r.Observed["windows_update_cache.state"] != "failed" {
		t.Fatalf("observed %v", r.Observed)
	}
}

func TestDiskCleanupMissingCategoriesAndNothingToDo(t *testing.T) {
	f := newFixture(t)
	root := t.TempDir()
	writeAged(t, filepath.Join(root, "temp", "new.tmp"), 10, time.Hour)
	o := f.opts()
	o.Maint, o.Disk = f.withMaint(), fakeDisk{root: root}
	r, _ := Run(job, f.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp", "delivery_optimization"}}), nil), o)
	expect(t, r, "no_change", "")
	if r.Observed["delivery_optimization.state"] != "missing" || r.Observed["temp.state"] != "cleaned" || !exists(filepath.Join(root, "temp", "new.tmp")) {
		t.Fatalf("observed %v", r.Observed)
	}
}

func TestDiskCleanupRefusals(t *testing.T) {
	f := newFixture(t)
	// No disk surface on this agent: failed before anything.
	r := f.runMaint(f.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp"}}), nil), f.withMaint())
	expect(t, r, "failed", "no_disk_cleanup")
	f2 := newFixture(t)
	r = f2.run(f2.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp"}, "path": "C:\\Users"}), nil))
	expect(t, r, "refused", "params_not_allowed")
	f3 := newFixture(t)
	p := basePlan()
	p["action"] = map[string]any{"id": "windows.disk.cleanup", "version": 1}
	p["params"] = map[string]any{"categories": []any{"temp"}}
	r = f3.run(f3.envelope(p, nil))
	expect(t, r, "refused", "risk_understated")
	// A root that is not a plain directory is not cleaned.
	f4 := newFixture(t)
	o := f4.opts()
	o.Maint, o.Disk = f4.withMaint(), fakeDisk{err: errors.New("cannot read")}
	r, _ = Run(job, f4.envelope(highPlan("windows.disk.cleanup", map[string]any{"categories": []any{"temp"}}), nil), o)
	expect(t, r, "failed", "category_failed")
}
