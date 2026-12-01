package pca

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// l15Adapter is a store double that records every Open, Close and counter value, and can refuse the Nth Open.
type l15Adapter struct {
	mu            sync.Mutex
	opens, closes int
	failOpen      int
	vals          []float64
	caps          StoreCapabilities
}

func (a *l15Adapter) Name() string                    { return "l15" }
func (a *l15Adapter) Capabilities() StoreCapabilities { return a.caps }
func (a *l15Adapter) Open() (StoreClient, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opens++
	if a.failOpen != 0 && a.opens == a.failOpen {
		return nil, errors.New("l15: open refused")
	}
	return &l15Client{a}, nil
}
func (a *l15Adapter) counts() (opens, closes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.opens, a.closes
}
func (a *l15Adapter) values() []float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]float64(nil), a.vals...)
}

type l15Client struct{ a *l15Adapter }

func (c *l15Client) Close() error {
	c.a.mu.Lock()
	defer c.a.mu.Unlock()
	c.a.closes++
	return nil
}
func (c *l15Client) ConsumeOnce(string, float64, float64) (bool, error) { return true, nil }
func (c *l15Client) Advance(_ string, v float64) (bool, error) {
	c.a.mu.Lock()
	defer c.a.mu.Unlock()
	c.a.vals = append(c.a.vals, v)
	return true, nil
}

type l15Restarting struct {
	*l15Adapter
	err   error
	calls int
}

func (r *l15Restarting) Restart() error { r.calls++; return r.err }

func TestL15WorkloadsReturnTheOpenError(t *testing.T) {
	o := StoreWorkloadOptions{Clients: 2}
	runs := map[string]func(StoreAdapter, string, StoreWorkloadOptions) (StoreWorkloadResult, error){
		"burst": RunStoreBurst, "concurrent": RunStoreConcurrent, "retention": RunStoreRetention,
	}
	for name, run := range runs {
		if _, err := run(&l15Adapter{failOpen: 1}, "consume", o); err == nil || err.Error() != "l15: open refused" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestL15RetentionClosesItsClients(t *testing.T) {
	a := &l15Adapter{}
	if _, err := RunStoreRetention(a, "advance", StoreWorkloadOptions{Clients: 2, RevisitKeys: 4}); err != nil {
		t.Fatal(err)
	}
	if opens, closes := a.counts(); opens != 2 || closes != 2 {
		t.Fatalf("opens %d closes %d", opens, closes)
	}
}

func TestL15DurabilityWritesThenRereadsTheSameCounter(t *testing.T) {
	a := &l15Adapter{}
	if _, err := RunStoreDurability(a, "advance", StoreWorkloadOptions{}); err != nil {
		t.Fatal(err)
	}
	if v := a.values(); len(v) != 3 || v[0] != 7 || v[1] != 7 || v[2] != 8 {
		t.Fatalf("counter values %v", v)
	}
	if opens, closes := a.counts(); opens != 2 || closes != 2 {
		t.Fatalf("both clients are closed: opens %d closes %d", opens, closes)
	}
}

func TestL15DurabilityErrors(t *testing.T) {
	if _, err := RunStoreDurability(&l15Adapter{failOpen: 1}, "consume", StoreWorkloadOptions{}); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("first open: %v", err)
	}
	if _, err := RunStoreDurability(&l15Adapter{failOpen: 2}, "consume", StoreWorkloadOptions{}); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("second open: %v", err)
	}
	r := &l15Restarting{l15Adapter: &l15Adapter{}, err: errors.New("l15: restart refused")}
	if _, err := RunStoreDurability(r, "consume", StoreWorkloadOptions{}); err == nil || err.Error() != "l15: restart refused" || r.calls != 1 {
		t.Fatalf("restart: %v (%d calls)", err, r.calls)
	}
}

func TestL15UnknownBuiltinAdapterListsTheKnownOnesSorted(t *testing.T) {
	// 30 extra registry entries (36 keys in all): the map order is hash-seeded and random, so the chance that an unsorted
	// listing happens to come out sorted is about 1/36!, far below 1e-12.
	names := []string{}
	for k := range StoreReferenceAdapters {
		names = append(names, k)
	}
	for i := 0; i < 30; i++ {
		k := fmt.Sprintf("l15-extra-%02d", (i*7)%30)
		StoreReferenceAdapters[k] = func(map[string]string) (StoreAdapter, error) { return nil, nil }
		names = append(names, k)
	}
	defer func() {
		for i := 0; i < 30; i++ {
			delete(StoreReferenceAdapters, fmt.Sprintf("l15-extra-%02d", i))
		}
	}()
	sort.Strings(names)
	want := "unknown built-in adapter 'nope' (known: " + strings.Join(names, ", ") + ")"
	if _, err := StoreLoadAdapter("builtin:nope", nil); err == nil || err.Error() != want {
		t.Fatalf("%v", err)
	}
}

func TestL15DurableFileAdapterErrors(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if a, err := StoreDurableFileAdapter(""); err == nil || a != nil {
		t.Fatalf("an unusable temp dir is refused: %v %v", a, err)
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := StoreDurableFileAdapter(filepath.Join(f, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := a.Open(); err == nil || c != nil {
		t.Fatalf("a directory under a file cannot be opened: %v %v", c, err)
	}
}

func TestL15DetectKinds(t *testing.T) {
	kinds, err := StoreDetectKinds(&l15Adapter{})
	if err != nil || strings.Join(kinds, ",") != "consume,advance" {
		t.Fatalf("%v %v", kinds, err)
	}
	no := false
	kinds, err = StoreDetectKinds(&l15Adapter{caps: StoreCapabilities{ConsumeOnce: &no}})
	if err != nil || strings.Join(kinds, ",") != "advance" {
		t.Fatalf("a declared false wins over the client: %v %v", kinds, err)
	}
	kinds, err = StoreDetectKinds(&l15Adapter{caps: StoreCapabilities{Advance: &no}})
	if err != nil || strings.Join(kinds, ",") != "consume" {
		t.Fatalf("%v %v", kinds, err)
	}
	if _, err = StoreDetectKinds(&l15Adapter{failOpen: 1}); err == nil {
		t.Fatal("an open error is returned")
	}
}

func TestL15ConformanceNeedsAnOperationAndAnOpenClient(t *testing.T) {
	if _, err := RunStoreConformance(&l15Adapter{failOpen: 1}, StoreConformanceOptions{}); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("%v", err)
	}
	no := false
	_, err := RunStoreConformance(&l15Adapter{caps: StoreCapabilities{ConsumeOnce: &no, Advance: &no}}, StoreConformanceOptions{})
	if err == nil || err.Error() != "l15: the client implements neither consumeOnce nor advance" {
		t.Fatalf("%v", err)
	}
}

func l15Op(res string, lo, call, ret float64) *StoreOp {
	return &StoreOp{Client: "c", Kind: "advance", Key: "k", Lo: lo, W: lo, Call: call, Ret: ret, Res: res}
}

func TestL15JudgeStatuses(t *testing.T) {
	allUnknown := storeJudge("burst", "advance", StoreWorkloadResult{Ops: []*StoreOp{l15Op("unknown", 1, 1, 2)}}, StoreCheckOptions{})
	if allUnknown.Status != "unresolved" || allUnknown.Note != "no definite answer was observed (every call failed or timed out)" {
		t.Fatalf("%+v", allUnknown)
	}
	one := storeJudge("burst", "advance", StoreWorkloadResult{Ops: []*StoreOp{l15Op("true", 1, 1, 2)}}, StoreCheckOptions{})
	if one.Status != "pass" || one.Note != "" || one.Unresolved != 0 {
		t.Fatalf("%+v", one)
	}
	ops := []*StoreOp{l15Op("unknown", 1, 1, 10), l15Op("unknown", 2, 2, 11), l15Op("true", 5, 3, 12)}
	budget := storeJudge("burst", "advance", StoreWorkloadResult{Ops: ops}, StoreCheckOptions{Budget: 1})
	if budget.Status != "unresolved" || budget.Unresolved != 1 || len(budget.Violations) != 0 || budget.Note != "" {
		t.Fatalf("one key over the search budget is unresolved: %+v", budget)
	}
}

// ---- the crash harness, with the test binary as the worker -----------------------------------------------------------------------

// TestL15WorkerEntry is the child process of the crash tests: it records the config it was given, and holds until the deadline when
// asked to.
func TestL15WorkerEntry(t *testing.T) {
	dir := os.Getenv("L15_WORKER_DIR")
	if dir == "" {
		t.Skip("only as a crash-harness child")
	}
	raw := os.Args[len(os.Args)-1]
	var cfg StoreWorkerConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, cfg.Proc+".json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("L15_WORKER_HOLD") != "" {
		for StoreClock() < cfg.Deadline {
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func l15RunCrash(t *testing.T, hold bool, o StoreCrashOptions) (StoreCrashResult, []StoreWorkerConfig, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("L15_WORKER_DIR", dir)
	if hold {
		t.Setenv("L15_WORKER_HOLD", "1")
	} else {
		t.Setenv("L15_WORKER_HOLD", "")
	}
	o.Worker = []string{os.Args[0], "-test.run=^TestL15WorkerEntry$", "--"}
	res, err := RunStoreCrash("consume", o)
	files, _ := filepath.Glob(filepath.Join(dir, "p*.json"))
	var cfgs []StoreWorkerConfig
	for _, f := range files {
		b, rerr := os.ReadFile(f)
		if rerr != nil {
			t.Fatal(rerr)
		}
		var c StoreWorkerConfig
		if jerr := json.Unmarshal(b, &c); jerr != nil {
			t.Fatal(jerr)
		}
		cfgs = append(cfgs, c)
	}
	return res, cfgs, err
}

func TestL15CrashDefaultsAreWhatEveryWorkerIsTold(t *testing.T) {
	hist := t.TempDir()
	res, cfgs, err := l15RunCrash(t, false, StoreCrashOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{Namespace: "l15ns", Seed: 9}, Dir: hist, KillEvery: -1, NoBackendCrash: true, Adapter: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Processes != 3 || res.Kills != 0 || res.BackendCrashes != 0 || len(cfgs) != 3 {
		t.Fatalf("%+v, %d configs", res, len(cfgs))
	}
	for i, c := range cfgs {
		proc := fmt.Sprintf("p%d", i)
		if c.Proc != proc || c.Clients != 4 || c.Kind != "consume" || c.Namespace != "l15ns" || c.Seed != uint32(9+7919*i) ||
			math.Abs(c.Deadline-c.Origin-3000) > 0.001 || c.File != filepath.Join(hist, "h-"+proc+".jsonl") ||
			c.WindowMs != 5 || c.Spread != 3 || c.Values != 20 || c.RetentionMs != 600000 || c.OpTimeoutMs != 5000 || c.Adapter != "x" {
			t.Fatalf("worker %d: %+v", i, c)
		}
	}
}

func TestL15CrashGivenValuesAreKept(t *testing.T) {
	res, cfgs, err := l15RunCrash(t, true, StoreCrashOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{Clients: 1, DurationMs: 600, Namespace: "l15ns", Seed: 9}, Processes: 2, KillEvery: -1, NoBackendCrash: true, Adapter: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Processes != 2 || res.Kills != 0 || len(cfgs) != 2 {
		t.Fatalf("a negative KillEvery never kills: %+v, %d configs", res, len(cfgs))
	}
	for i, c := range cfgs {
		if c.Clients != 1 || math.Abs(c.Deadline-c.Origin-600) > 0.001 {
			t.Fatalf("worker %d: %+v", i, c)
		}
	}
}

func TestL15CrashMakesAHistoryDirectory(t *testing.T) {
	_, cfgs, err := l15RunCrash(t, false, StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{Seed: 9}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Adapter: "x"})
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("%v %d", err, len(cfgs))
	}
	d := filepath.Dir(cfgs[0].File)
	defer os.RemoveAll(d)
	if !strings.HasPrefix(filepath.Base(d), "pcasc-hist-") || filepath.Base(cfgs[0].File) != "h-p0.jsonl" {
		t.Fatalf("history file %q", cfgs[0].File)
	}
}

type l15Ctl struct {
	mu                          sync.Mutex
	crashes, restarts, teardown int
}

func (c *l15Ctl) Name() string                    { return "l15-ctl" }
func (c *l15Ctl) Capabilities() StoreCapabilities { return StoreCapabilities{} }
func (c *l15Ctl) Open() (StoreClient, error)      { return &l15Client{&l15Adapter{}}, nil }
func (c *l15Ctl) Crash() error                    { c.mu.Lock(); c.crashes++; c.mu.Unlock(); return nil }
func (c *l15Ctl) Restart() error                  { c.mu.Lock(); c.restarts++; c.mu.Unlock(); return nil }
func (c *l15Ctl) Teardown() error                 { c.mu.Lock(); c.teardown++; c.mu.Unlock(); return nil }

// The default period (400 ms) is what is under test, so the margins come from the run length: the worker is held 8 s, and the crash
// window (clock past half, 4 s) leaves 3.6 s of iterations.
func TestL15CrashKillsAWorkerAndCrashesTheBackendOnce(t *testing.T) {
	ctl := &l15Ctl{}
	StoreRegisterAdapter("l15-ctl", func(map[string]string) (StoreAdapter, error) { return ctl, nil })
	res, _, err := l15RunCrash(t, true, StoreCrashOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 8000, Seed: 9}, Processes: 1, Adapter: "l15-ctl", Dir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kills < 1 || res.Processes != 1+res.Kills {
		t.Fatalf("a lone live worker is killed and replaced under the default period: %+v", res)
	}
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	if res.BackendCrashes != 1 || ctl.crashes != 1 || ctl.restarts != 1 || ctl.teardown != 1 {
		t.Fatalf("crash %d restart %d teardown %d, reported %d", ctl.crashes, ctl.restarts, ctl.teardown, res.BackendCrashes)
	}
}

func TestL15CrashNeedsAWorkerCommand(t *testing.T) {
	if _, err := RunStoreCrash("consume", StoreCrashOptions{}); err == nil || err.Error() != "RunStoreCrash: a worker command is required" {
		t.Fatalf("%v", err)
	}
}

func TestL15CrashSkipsKillsWhenNoWorkerIsAlive(t *testing.T) {
	tr, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true command")
	}
	res, err := RunStoreCrash("consume", StoreCrashOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 4000, Seed: 9}, Worker: []string{tr}, Processes: 1, KillEvery: 3000, NoBackendCrash: true, Dir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kills != 0 || res.Processes != 1 {
		t.Fatalf("an exited worker leaves nobody to kill (the one kill check is 3 s in, long after true exits): %+v", res)
	}
}

func TestL15CrashReturnsAReplacementSpawnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script worker")
	}
	d := t.TempDir()
	script, ready := filepath.Join(d, "worker.sh"), filepath.Join(d, "ready")
	// the worker signals it started through a file; the test removes the script only then, and the one kill check is 3 s later
	if err := os.WriteFile(script, []byte("#!/bin/sh\n: > '"+ready+"'\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; i < 3000; i++ {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.Remove(script)
	}()
	_, err := RunStoreCrash("consume", StoreCrashOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 7000, Seed: 9}, Worker: []string{script}, Processes: 1, KillEvery: 3000, NoBackendCrash: true, Dir: t.TempDir(),
	})
	if err == nil {
		t.Fatal("the replacement worker cannot start, and that is returned")
	}
}
