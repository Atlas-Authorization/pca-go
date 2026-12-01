package pca

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// More mutation kills for storeconformance_runner.go (reuses the l15 store double and crash worker).

func TestN8xStoreParallelRunsEveryIndexOnce(t *testing.T) {
	var mu sync.Mutex
	got := map[int]int{}
	storeParallel(4, func(i int) { mu.Lock(); got[i]++; mu.Unlock() })
	if len(got) != 4 || got[0] != 1 || got[1] != 1 || got[2] != 1 || got[3] != 1 {
		t.Fatalf("%v", got)
	}
}

func TestN8xStoreBurstAndConcurrentCloseTheirClients(t *testing.T) {
	a := &l15Adapter{}
	if _, err := RunStoreBurst(a, "consume", StoreWorkloadOptions{Clients: 2, Rounds: 1}); err != nil {
		t.Fatal(err)
	}
	if opens, closes := a.counts(); opens != 2 || closes != 2 {
		t.Fatalf("burst: opens %d closes %d", opens, closes)
	}
	b := &l15Adapter{}
	if _, err := RunStoreConcurrent(b, "consume", StoreWorkloadOptions{Clients: 2, DurationMs: 5}); err != nil {
		t.Fatal(err)
	}
	if opens, closes := b.counts(); opens != 2 || closes != 2 {
		t.Fatalf("concurrent: opens %d closes %d", opens, closes)
	}
}

func TestN8xStoreRetentionWritesAndRevisitsEveryKey(t *testing.T) {
	a := &l15Adapter{}
	res, err := RunStoreRetention(a, "advance", StoreWorkloadOptions{Clients: 2, RevisitKeys: 5, Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	perKey := map[string]int{}
	for _, op := range res.Ops {
		perKey[op.Key]++
	}
	if len(res.Ops) != 10 || len(perKey) != 5 {
		t.Fatalf("%d ops over %d keys", len(res.Ops), len(perKey))
	}
	for k, n := range perKey {
		if n != 2 || !strings.HasPrefix(k, "ns:advance:keep:") {
			t.Fatalf("key %s written and revisited %d times", k, n)
		}
	}
	if _, has := perKey["ns:advance:keep:0"]; !has {
		t.Fatal("the first key is part of the run")
	}
	vals := a.values()
	if len(vals) != 10 {
		t.Fatalf("%v", vals)
	}
	for _, v := range vals {
		if v != 1 {
			t.Fatalf("the retention counter is 1: %v", vals)
		}
	}
}

func TestN8xStoreDurabilityConsumeHasTwoOperations(t *testing.T) {
	res, err := RunStoreDurability(&l15Adapter{}, "consume", StoreWorkloadOptions{})
	if err != nil || len(res.Ops) != 2 {
		t.Fatalf("a consume run is a write and a read: %d ops, %v", len(res.Ops), err)
	}
	if res.Note != "no Restart hook: clients closed and re-opened only" {
		t.Fatalf("note %q", res.Note)
	}
	res, err = RunStoreDurability(&l15Restarting{l15Adapter: &l15Adapter{}}, "consume", StoreWorkloadOptions{})
	if err != nil || res.Note != "backend restarted between write and read" {
		t.Fatalf("note %q %v", res.Note, err)
	}
}

func TestN8xStoreJudgeKeepsTheWorkloadNote(t *testing.T) {
	ok := storeJudge("burst", "advance", StoreWorkloadResult{Ops: []*StoreOp{l15Op("true", 1, 1, 2)}, Note: "n"}, StoreCheckOptions{})
	if ok.Note != "n" {
		t.Fatalf("%q", ok.Note)
	}
	unknown := storeJudge("burst", "advance", StoreWorkloadResult{Ops: []*StoreOp{l15Op("unknown", 1, 1, 2)}, Note: "n"}, StoreCheckOptions{})
	if unknown.Note != "n; no definite answer was observed (every call failed or timed out)" {
		t.Fatalf("%q", unknown.Note)
	}
}

func TestN8xStoreRunTestRefusals(t *testing.T) {
	a := &l15Adapter{}
	const note = "needs the worker command (the crash test runs the adapter in child processes)"
	for name, o := range map[string]StoreConformanceOptions{"no crash options": {}, "no worker": {Crash: &StoreCrashOptions{}}} {
		r, err := RunStoreTest(a, "crash", "consume", o)
		if err != nil || r.Status != "skip" || r.Note != note || r.Test != "crash" || r.Kind != "consume" {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
	}
	if _, err := RunStoreTest(a, "bogus", "consume", StoreConformanceOptions{}); err == nil || err.Error() != `unknown test "bogus"` {
		t.Fatalf("%v", err)
	}
	if _, err := RunStoreTest(&l15Adapter{failOpen: 1}, "burst", "consume", StoreConformanceOptions{}); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("a workload error is returned: %v", err)
	}
}

func TestN8xStoreRunTestCrashGetsTheWorkloadOptions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("L15_WORKER_DIR", dir)
	t.Setenv("L15_WORKER_HOLD", "")
	o := StoreConformanceOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{Clients: 1, DurationMs: 300, Namespace: "n8ns", Seed: 9},
		Crash: &StoreCrashOptions{Worker: []string{os.Args[0], "-test.run=^TestL15WorkerEntry$", "--"}, Processes: 1, KillEvery: -1, NoBackendCrash: true,
			Adapter: "x", Dir: t.TempDir()},
	}
	if _, err := RunStoreTest(&l15Adapter{}, "crash", "consume", o); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "p0.json"))
	if err != nil {
		t.Fatalf("the crash run started a worker: %v", err)
	}
	var cfg StoreWorkerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Clients != 1 || cfg.Namespace != "n8ns" || cfg.Kind != "consume" || math.Abs(cfg.Deadline-cfg.Origin-300) > 0.001 {
		t.Fatalf("%+v", cfg)
	}
}

func TestN8xStoreConformanceRunsEveryTestByDefault(t *testing.T) {
	rep, err := RunStoreConformance(&l15Adapter{}, StoreConformanceOptions{
		StoreWorkloadOptions: StoreWorkloadOptions{Clients: 2, Rounds: 1, DurationMs: 5, RevisitKeys: 2}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rep.Tests {
		got = append(got, r.Test+"/"+r.Kind)
	}
	want := "burst/consume burst/advance concurrent/consume concurrent/advance retention/consume retention/advance durability/consume durability/advance crash/consume crash/advance"
	if strings.Join(got, " ") != want {
		t.Fatalf("%v", got)
	}
	if _, err := RunStoreConformance(&l15Adapter{failOpen: 2}, StoreConformanceOptions{}); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("a test error is returned: %v", err)
	}
}

func TestN8xStoreLoadAdapterEdges(t *testing.T) {
	if _, err := StoreLoadAdapter("n8x-never-registered", nil); err == nil || err.Error() != "n8x-never-registered: no store adapter registered under this name (StoreRegisterAdapter)" {
		t.Fatalf("%v", err)
	}
	StoreRegisterAdapter("n8x-writes", func(o map[string]string) (StoreAdapter, error) { o["seen"] = "yes"; return &l15Adapter{}, nil })
	if a, err := StoreLoadAdapter("n8x-writes", nil); err != nil || a == nil {
		t.Fatalf("a factory may write to the options it is given: %v %v", a, err)
	}
	a, err := StoreLoadAdapter("builtin:bad-evicting", nil)
	if err != nil || !strings.Contains(a.Name(), "capacity 64,") {
		t.Fatalf("default capacity: %v %v", a, err)
	}
	a, err = StoreLoadAdapter("builtin:bad-evicting", map[string]string{"capacity": "7"})
	if err != nil || !strings.Contains(a.Name(), "capacity 7,") {
		t.Fatalf("given capacity: %v %v", a, err)
	}
	if _, err = StoreLoadAdapter("builtin:bad-evicting", map[string]string{"capacity": "x"}); err == nil || err.Error() != "capacity must be an integer" {
		t.Fatalf("%v", err)
	}
}

func TestN8xStoreDurableConsumeIsLiveAtItsHorizon(t *testing.T) {
	a, err := StoreDurableFileAdapter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := l4cStoreOpen(t, a)
	if !l4cConsume(t, c, "k", 10, 5) {
		t.Fatal("first consume")
	}
	if l4cConsume(t, c, "k", 30, 10) {
		t.Fatal("a key whose horizon equals now is still live")
	}
}

func TestN8xStoreWorkerMain(t *testing.T) {
	StoreRegisterAdapter("n8x-ok", func(map[string]string) (StoreAdapter, error) { return &l15Adapter{}, nil })
	StoreRegisterAdapter("n8x-open-fails", func(map[string]string) (StoreAdapter, error) { return &l15Adapter{failOpen: 1}, nil })
	cfg := func(adapter, file string) StoreWorkerConfig {
		now := StoreClock()
		return StoreWorkerConfig{Adapter: adapter, Kind: "advance", Proc: "p9", File: file, Clients: 1, Namespace: "ns", WindowMs: 5, Spread: 3,
			Values: 20, RetentionMs: 1000, OpTimeoutMs: 1000, Origin: now, Deadline: now - 1, Seed: 1}
	}
	good := filepath.Join(t.TempDir(), "h.jsonl")
	if err := StoreWorkerMain(cfg("n8x-unknown", good)); err == nil || err.Error() != "n8x-unknown: no store adapter registered under this name (StoreRegisterAdapter)" {
		t.Fatalf("unknown adapter: %v", err)
	}
	if err := StoreWorkerMain(cfg("n8x-ok", filepath.Join(t.TempDir(), "missing", "h.jsonl"))); err == nil {
		t.Fatal("an unusable history file is an error")
	}
	if err := StoreWorkerMain(cfg("n8x-open-fails", good)); err == nil || err.Error() != "l15: open refused" {
		t.Fatalf("open error: %v", err)
	}
	if err := StoreWorkerMain(cfg("n8x-ok", filepath.Join(t.TempDir(), "ok.jsonl"))); err != nil {
		t.Fatalf("a worker whose deadline has passed does nothing and succeeds: %v", err)
	}
}
