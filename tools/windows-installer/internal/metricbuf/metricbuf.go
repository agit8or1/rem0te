// Package metricbuf is the signed agent's offline metric buffer (0.288,
// agent.offline-metric-buffer, §295; ClientSt0r feature 18).
//
// The heartbeat (the PowerShell the installer writes, windows-script.ts)
// reads processor, memory and system-disk use every beat and sends them; the
// portal stamps them with its own clock as they arrive. A heartbeat that
// cannot reach the portal used to lose its reading, so an offline computer had
// a gap in its history. Now the heartbeat hands the reading to
//
//	rem0te-agent.exe metric-buffer push -cpu N -mem-total N ...
//
// which keeps it here, stamped with this computer's clock. The next heartbeat
// that goes asks for the oldest of them (`pending`, at most MaxBatch, with the
// computer's clock at the time of asking, `sentAt`, so the portal can correct
// for a clock that is wrong) and, once the portal has acknowledged the newest
// one it took, removes everything up to it (`ack -through AT`).
//
// Bounded: at most MaxSamples readings (24 hours at the three-minute
// heartbeat); when it is full the oldest is dropped and counted. Two readings
// closer than MinSpacing keep the first. The file is the agent's state
// directory's, written atomically under a lock, never larger than MaxFileBytes;
// one that does not parse is set aside (renamed .bad) and the buffer starts
// again, so a damaged file costs readings, never the heartbeat.
//
// The portal decides where each reading lands (apps/api/src/metrics/
// metric-buffer.ts): never in the future, never more than 24 hours back.
// Nothing here is trusted by it beyond the numbers' ranges.
package metricbuf

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/flock"
)

const (
	FileName     = "metric-buffer.json"
	lockName     = "metric-buffer.lock"
	Schema       = 1
	MaxSamples   = 480
	MaxBatch     = 120
	MinSpacing   = 55 * time.Second
	MaxFileBytes = 1 << 20
	// TimeFormat is the device clock as sent: UTC, to the second.
	TimeFormat = "2006-01-02T15:04:05Z"
	maxMB      = 1<<31 - 1
)

var atRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// Sample is one heartbeat's reading. A nil field was not read.
type Sample struct {
	At        string `json:"at"`
	CPU       *int   `json:"cpuLoadPercent,omitempty"`
	MemTotal  *int   `json:"memoryTotalMb,omitempty"`
	MemFree   *int   `json:"memoryFreeMb,omitempty"`
	DiskTotal *int   `json:"systemDiskTotalMb,omitempty"`
	DiskFree  *int   `json:"systemDiskFreeMb,omitempty"`
}

type file struct {
	Schema  int      `json:"schema"`
	Dropped int      `json:"dropped"`
	Samples []Sample `json:"samples"`
}

// Batch is what the heartbeat sends as bufferedMetrics.
type Batch struct {
	SentAt  string   `json:"sentAt"`
	Dropped int      `json:"dropped,omitempty"`
	Samples []Sample `json:"samples"`
}

// PushResult says what Push did.
type PushResult struct {
	Kept    bool `json:"kept"`
	Dropped int  `json:"dropped"`
	Held    int  `json:"held"`
}

func validRange(p *int, max int) bool { return p == nil || (*p >= 0 && *p <= max) }

// Valid reports whether a reading carries at least one value and every value is in range.
func (s Sample) Valid() bool {
	if s.CPU == nil && s.MemTotal == nil && s.MemFree == nil && s.DiskTotal == nil && s.DiskFree == nil {
		return false
	}
	return validRange(s.CPU, 100) && validRange(s.MemTotal, maxMB) && validRange(s.MemFree, maxMB) &&
		validRange(s.DiskTotal, maxMB) && validRange(s.DiskFree, maxMB)
}

func withLock(dir string, fn func() error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lk, err := flock.Wait(filepath.Join(dir, lockName), 10*time.Second, 50*time.Millisecond)
	if err != nil {
		return err
	}
	defer lk.Release()
	return fn()
}

func load(dir string) file {
	p := filepath.Join(dir, FileName)
	fi, err := os.Stat(p)
	if err != nil {
		return file{Schema: Schema}
	}
	var f file
	b, rerr := os.ReadFile(p)
	if fi.Size() > MaxFileBytes || rerr != nil || json.Unmarshal(b, &f) != nil || f.Schema != Schema || f.Dropped < 0 || len(f.Samples) > MaxSamples {
		_ = os.Rename(p, p+".bad")
		return file{Schema: Schema}
	}
	// Keep only well-formed readings, oldest first, as written.
	kept := f.Samples[:0]
	for _, s := range f.Samples {
		if atRE.MatchString(s.At) && s.Valid() {
			kept = append(kept, s)
		}
	}
	f.Samples = kept
	return f
}

func save(dir string, f file) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, FileName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Push keeps one reading, stamped with now (this computer's clock).
func Push(dir string, s Sample, now time.Time) (PushResult, error) {
	var res PushResult
	if !s.Valid() {
		return res, errors.New("metricbuf: a reading needs at least one value, each in range")
	}
	s.At = now.UTC().Format(TimeFormat)
	err := withLock(dir, func() error {
		f := load(dir)
		if n := len(f.Samples); n > 0 {
			last, perr := time.Parse(TimeFormat, f.Samples[n-1].At)
			if perr == nil && now.UTC().Sub(last) < MinSpacing && now.UTC().Sub(last) >= 0 {
				res.Held, res.Dropped = n, f.Dropped
				return nil
			}
		}
		f.Samples = append(f.Samples, s)
		if over := len(f.Samples) - MaxSamples; over > 0 {
			f.Samples = append([]Sample(nil), f.Samples[over:]...)
			f.Dropped += over
		}
		res.Kept, res.Held, res.Dropped = true, len(f.Samples), f.Dropped
		return save(dir, f)
	})
	return res, err
}

// Pending is the oldest MaxBatch readings, with the computer's clock now.
func Pending(dir string, now time.Time) (Batch, error) {
	b := Batch{SentAt: now.UTC().Format(TimeFormat), Samples: []Sample{}}
	err := withLock(dir, func() error {
		f := load(dir)
		n := len(f.Samples)
		if n > MaxBatch {
			n = MaxBatch
		}
		b.Samples = append(b.Samples, f.Samples[:n]...)
		b.Dropped = f.Dropped
		return nil
	})
	return b, err
}

// Ack removes every reading up to and including through (a device time the
// portal acknowledged). The dropped count is cleared with it: it was sent.
func Ack(dir, through string) (int, error) {
	if !atRE.MatchString(through) {
		return 0, errors.New("metricbuf: the acknowledgement is not a device time")
	}
	t, err := time.Parse(TimeFormat, through)
	if err != nil {
		return 0, err
	}
	removed := 0
	err = withLock(dir, func() error {
		f := load(dir)
		kept := []Sample{}
		for _, s := range f.Samples {
			at, perr := time.Parse(TimeFormat, s.At)
			if perr == nil && !at.After(t) {
				removed++
				continue
			}
			kept = append(kept, s)
		}
		if removed == 0 {
			return nil
		}
		f.Samples, f.Dropped = kept, 0
		if len(kept) == 0 {
			err := os.Remove(filepath.Join(dir, FileName))
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return save(dir, f)
	})
	return removed, err
}

// Main is the `metric-buffer` subcommand, for the agent and the simulator
// alike: push, pending or ack, against dir. It prints JSON and returns the
// exit code. now is this computer's clock.
func Main(args []string, dir string, out io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		fmt.Fprintln(out, `{"error":"usage: metric-buffer push|pending|ack"}`)
		return 2
	}
	emit := func(v any) int {
		b, _ := json.Marshal(v)
		fmt.Fprintln(out, string(b))
		return 0
	}
	fail := func(err error) int {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		fmt.Fprintln(out, string(b))
		return 1
	}
	switch args[0] {
	case "push":
		fs := flag.NewFlagSet("push", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cpu := fs.Int("cpu", -1, "processor load, percent")
		mt := fs.Int("mem-total", -1, "memory, MB")
		mf := fs.Int("mem-free", -1, "free memory, MB")
		dt := fs.Int("disk-total", -1, "system disk, MB")
		df := fs.Int("disk-free", -1, "free system disk, MB")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return fail(errors.New("metric-buffer push: unknown arguments"))
		}
		opt := func(v int) *int {
			if v < 0 {
				return nil
			}
			return &v
		}
		r, err := Push(dir, Sample{CPU: opt(*cpu), MemTotal: opt(*mt), MemFree: opt(*mf), DiskTotal: opt(*dt), DiskFree: opt(*df)}, now())
		if err != nil {
			return fail(err)
		}
		return emit(r)
	case "pending":
		if len(args) != 1 {
			return fail(errors.New("metric-buffer pending takes no arguments"))
		}
		b, err := Pending(dir, now())
		if err != nil {
			return fail(err)
		}
		return emit(b)
	case "ack":
		fs := flag.NewFlagSet("ack", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		through := fs.String("through", "", "the newest device time the portal acknowledged")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return fail(errors.New("metric-buffer ack: unknown arguments"))
		}
		n, err := Ack(dir, *through)
		if err != nil {
			return fail(err)
		}
		return emit(map[string]int{"removed": n})
	}
	return fail(fmt.Errorf("metric-buffer: unknown command %q", args[0]))
}
