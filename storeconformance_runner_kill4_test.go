package pca

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestK17xStoreClientKindsByOperation(t *testing.T) {
	consume := func(string, float64, float64) (bool, error) { return true, nil }
	advance := func(string, float64) (bool, error) { return true, nil }
	both := storeMakeClient(consume, advance)
	if _, ok := both.(StoreConsumer); !ok {
		t.Fatal("a client given both operations consumes")
	}
	if _, ok := both.(StoreAdvancer); !ok {
		t.Fatal("a client given both operations advances")
	}
	adv := storeMakeClient(nil, advance)
	if _, ok := adv.(StoreAdvancer); !ok {
		t.Fatal("an advance-only client advances")
	}
	if _, ok := adv.(StoreConsumer); ok {
		t.Fatal("an advance-only client does not consume")
	}
}

// k17xTeardownAdapter hands the worker a shared close counter and counts its own teardown.
type k17xTeardownAdapter struct {
	*l15Adapter
	mu       sync.Mutex
	teardown int
}

func (a *k17xTeardownAdapter) Teardown() error { a.mu.Lock(); a.teardown++; a.mu.Unlock(); return nil }

func k17xWorkerCfg(adapter, file string, clients int, deadline float64) StoreWorkerConfig {
	return StoreWorkerConfig{Adapter: adapter, Kind: "advance", Proc: "p9", File: file, Clients: clients, Namespace: "ns", WindowMs: 5, Spread: 3,
		Values: 20, RetentionMs: 1000, OpTimeoutMs: 1000, Origin: StoreClock(), Deadline: deadline, Seed: 1}
}

func TestK17xStoreWorkerClosesItsClientsAndTearsTheAdapterDown(t *testing.T) {
	inner := &l15Adapter{}
	td := &k17xTeardownAdapter{l15Adapter: inner}
	StoreRegisterAdapter("k17x-teardown", func(map[string]string) (StoreAdapter, error) { return td, nil })
	if err := StoreWorkerMain(k17xWorkerCfg("k17x-teardown", filepath.Join(t.TempDir(), "h.jsonl"), 2, StoreClock()-1)); err != nil {
		t.Fatal(err)
	}
	if opens, closes := inner.counts(); opens != 2 || closes != 2 {
		t.Fatalf("every worker client is closed: opens %d closes %d", opens, closes)
	}
	td.mu.Lock()
	defer td.mu.Unlock()
	if td.teardown != 1 {
		t.Fatalf("a teardown-capable adapter is torn down once: %d", td.teardown)
	}
}

// k17xFirstValueAdapter records the first counter each client (by open order) is asked to advance to, then lets the call time out.
type k17xFirstValueAdapter struct {
	mu     sync.Mutex
	opened int
	first  map[int]float64
}

func (a *k17xFirstValueAdapter) Name() string                    { return "k17x-first" }
func (a *k17xFirstValueAdapter) Capabilities() StoreCapabilities { return StoreCapabilities{} }
func (a *k17xFirstValueAdapter) Open() (StoreClient, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opened++
	return &k17xFirstValueClient{a: a, idx: a.opened - 1}, nil
}

type k17xFirstValueClient struct {
	a   *k17xFirstValueAdapter
	idx int
}

func (c *k17xFirstValueClient) Close() error { return nil }
func (c *k17xFirstValueClient) Advance(_ string, v float64) (bool, error) {
	c.a.mu.Lock()
	if _, has := c.a.first[c.idx]; !has {
		c.a.first[c.idx] = v
	}
	c.a.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	return true, nil
}

// Client i of a worker draws from the generator seeded seed+i, so the second client's first value is the second draw of seed+1.
func TestK17xStoreWorkerSeedsEachClientSeparately(t *testing.T) {
	const seed, spread, values = 12345, 1000000, 1000000
	draw := func(s uint32) float64 {
		r := StorePrng(s)
		r(spread)
		return r(values)
	}
	want := draw(seed + 1)
	if want == draw(seed-1) || want == draw(seed) {
		t.Fatalf("precondition: the neighbouring seeds draw differently")
	}
	a := &k17xFirstValueAdapter{first: map[int]float64{}}
	StoreRegisterAdapter("k17x-first", func(map[string]string) (StoreAdapter, error) { return a, nil })
	cfg := k17xWorkerCfg("k17x-first", filepath.Join(t.TempDir(), "h.jsonl"), 2, StoreClock()+3000)
	cfg.Seed, cfg.Spread, cfg.Values = seed, spread, values
	if err := StoreWorkerMain(cfg); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if got, has := a.first[1]; !has || got != want {
		t.Fatalf("the second client starts from seed+1: got %v (%v), want %v", got, has, want)
	}
	if got, has := a.first[0]; !has || got != draw(seed) {
		t.Fatalf("the first client starts from the seed: got %v (%v), want %v", got, has, draw(seed))
	}
}

func TestK17xCrashRefusesAnUnusableHistoryDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TMPDIR is not the temp directory on windows")
	}
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	res, err := RunStoreCrash("consume", StoreCrashOptions{Worker: []string{"k17x-never-started"}, KillEvery: -1, NoBackendCrash: true})
	if err == nil || len(res.Ops) != 0 {
		t.Fatalf("a history directory that cannot be made is an error: %+v %v", res, err)
	}
}

// A duration of exactly 1 ms is a given value, not a missing one.
func TestK17xCrashKeepsAOneMillisecondDuration(t *testing.T) {
	_, cfgs, err := l15RunCrash(t, false, StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 1, Seed: 9}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Adapter: "x", Dir: t.TempDir()})
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("%v %d", err, len(cfgs))
	}
	if math.Abs(cfgs[0].Deadline-cfgs[0].Origin-1) > 0.001 {
		t.Fatalf("deadline - origin = %v, want 1", cfgs[0].Deadline-cfgs[0].Origin)
	}
	_ = os.Remove(cfgs[0].File)
}
