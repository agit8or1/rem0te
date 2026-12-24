package metricbuf

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ip(v int) *int { return &v }

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func reading(cpu int) Sample { return Sample{CPU: ip(cpu), MemTotal: ip(16384), MemFree: ip(8192)} }

func TestPushStampsDeviceClockAndKeepsOrder(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		r, err := Push(dir, reading(10+i), t0.Add(time.Duration(i)*3*time.Minute))
		if err != nil || !r.Kept || r.Held != i+1 {
			t.Fatalf("push %d: %+v %v", i, r, err)
		}
	}
	b, err := Pending(dir, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if b.SentAt != "2026-12-24T10:10:00Z" || len(b.Samples) != 3 {
		t.Fatalf("batch %+v", b)
	}
	for i, s := range b.Samples {
		want := t0.Add(time.Duration(i) * 3 * time.Minute).Format(TimeFormat)
		if s.At != want || *s.CPU != 10+i {
			t.Fatalf("sample %d: %+v, want at %s", i, s, want)
		}
	}
}

func TestPushKeepsTheFirstOfTwoCloseReadings(t *testing.T) {
	dir := t.TempDir()
	if r, _ := Push(dir, reading(1), t0); !r.Kept {
		t.Fatal("first not kept")
	}
	if r, _ := Push(dir, reading(2), t0.Add(30*time.Second)); r.Kept || r.Held != 1 {
		t.Fatalf("a reading inside MinSpacing was kept: %+v", r)
	}
	if r, _ := Push(dir, reading(3), t0.Add(MinSpacing)); !r.Kept || r.Held != 2 {
		t.Fatalf("a reading at MinSpacing was not kept: %+v", r)
	}
}

func TestBoundedOldestDropped(t *testing.T) {
	dir := t.TempDir()
	extra := 7
	for i := 0; i < MaxSamples+extra; i++ {
		if _, err := Push(dir, reading(i%101), t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	f := load(dir)
	if len(f.Samples) != MaxSamples || f.Dropped != extra {
		t.Fatalf("held %d dropped %d", len(f.Samples), f.Dropped)
	}
	if f.Samples[0].At != t0.Add(time.Duration(extra)*time.Minute).Format(TimeFormat) {
		t.Fatalf("the oldest were not the ones dropped: first is %s", f.Samples[0].At)
	}
	b, _ := Pending(dir, t0.Add(48*time.Hour))
	if len(b.Samples) != MaxBatch || b.Dropped != extra || b.Samples[0].At != f.Samples[0].At {
		t.Fatalf("pending: %d samples, dropped %d", len(b.Samples), b.Dropped)
	}
	if fi, err := os.Stat(filepath.Join(dir, FileName)); err != nil || fi.Size() > MaxFileBytes {
		t.Fatalf("file size: %v %v", fi, err)
	}
}

func TestAckRemovesThroughAndClearsDropped(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < MaxSamples+2; i++ {
		Push(dir, reading(5), t0.Add(time.Duration(i)*time.Minute))
	}
	b, _ := Pending(dir, t0.Add(9*time.Hour))
	n, err := Ack(dir, b.Samples[len(b.Samples)-1].At)
	if err != nil || n != MaxBatch {
		t.Fatalf("ack removed %d: %v", n, err)
	}
	f := load(dir)
	if len(f.Samples) != MaxSamples-MaxBatch || f.Dropped != 0 {
		t.Fatalf("after ack: %d held, dropped %d", len(f.Samples), f.Dropped)
	}
	// The next batch starts after what was acknowledged, in order.
	b2, _ := Pending(dir, t0.Add(9*time.Hour))
	if b2.Samples[0].At <= b.Samples[len(b.Samples)-1].At {
		t.Fatalf("next batch starts at %s", b2.Samples[0].At)
	}
	// An acknowledgement repeated (a lost answer, sent again) removes nothing more.
	if n, _ := Ack(dir, b.Samples[len(b.Samples)-1].At); n != 0 {
		t.Fatalf("a repeated ack removed %d", n)
	}
	// Acknowledging everything removes the file.
	if _, err := Ack(dir, "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !os.IsNotExist(err) {
		t.Fatalf("file left behind: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	if _, err := Push(dir, Sample{}, t0); err == nil {
		t.Fatal("an empty reading was kept")
	}
	if _, err := Push(dir, Sample{CPU: ip(101)}, t0); err == nil {
		t.Fatal("cpu 101 was kept")
	}
	if _, err := Push(dir, Sample{MemFree: ip(-1)}, t0); err == nil {
		t.Fatal("a negative value was kept")
	}
	for _, bad := range []string{"", "2026-12-24", "2026-12-24T10:00:00+01:00", "../x", "2026-12-24T10:00:00.5Z"} {
		if _, err := Ack(dir, bad); err == nil {
			t.Fatalf("ack %q accepted", bad)
		}
	}
}

func TestDamagedFileIsSetAside(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte("{not json"), 0o600)
	r, err := Push(dir, reading(1), t0)
	if err != nil || !r.Kept || r.Held != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName+".bad")); err != nil {
		t.Fatal("the damaged file was not set aside")
	}
	// A well-formed file with a reading out of range: that reading is ignored.
	f := file{Schema: Schema, Samples: []Sample{{At: "2026-12-24T09:00:00Z", CPU: ip(400)}, {At: "bad", CPU: ip(1)}, {At: "2026-12-24T09:03:00Z", CPU: ip(4)}}}
	b, _ := json.Marshal(f)
	os.WriteFile(filepath.Join(dir, FileName), b, 0o600)
	p, _ := Pending(dir, t0)
	if len(p.Samples) != 1 || *p.Samples[0].CPU != 4 {
		t.Fatalf("pending %+v", p)
	}
}

func TestMainCommands(t *testing.T) {
	dir := t.TempDir()
	clock := t0
	now := func() time.Time { return clock }
	var out bytes.Buffer
	if code := Main([]string{"push", "-cpu", "12", "-mem-total", "100", "-mem-free", "40", "-disk-total", "-1"}, dir, &out, now); code != 0 || !strings.Contains(out.String(), `"kept":true`) {
		t.Fatalf("push: %d %s", code, out.String())
	}
	clock = clock.Add(3 * time.Minute)
	out.Reset()
	Main([]string{"push", "-cpu", "15"}, dir, &out, now)
	out.Reset()
	if code := Main([]string{"pending"}, dir, &out, now); code != 0 {
		t.Fatalf("pending: %d", code)
	}
	var b Batch
	if err := json.Unmarshal(out.Bytes(), &b); err != nil || len(b.Samples) != 2 || b.Samples[0].DiskTotal != nil || *b.Samples[0].MemFree != 40 {
		t.Fatalf("pending: %s", out.String())
	}
	out.Reset()
	if code := Main([]string{"ack", "-through", b.Samples[0].At}, dir, &out, now); code != 0 || !strings.Contains(out.String(), `"removed":1`) {
		t.Fatalf("ack: %s", out.String())
	}
	for _, bad := range [][]string{{}, {"nope"}, {"push", "-cpu", "x"}, {"push", "stray"}, {"pending", "x"}, {"ack", "-through", "yesterday"}, {"push"}} {
		out.Reset()
		if code := Main(bad, dir, &out, now); code == 0 {
			t.Fatalf("%v accepted: %s", bad, out.String())
		}
	}
}
