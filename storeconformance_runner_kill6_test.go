package pca

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Kill tests (lane p6) for storeconformance_runner.go.

// A panicking operation settles as unknown at once, not when the timeout runs out.
func TestP6xStoreSettlePanicReturnsAtOnce(t *testing.T) {
	ch := make(chan string, 1)
	go func() { ch <- StoreSettle(func() (bool, error) { panic("boom") }, 600_000) }()
	select {
	case got := <-ch:
		if got != "unknown" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a panic is settled immediately; it waited for the timeout")
	}
}

func TestP6xStoreOpenClientsOpensExactlyN(t *testing.T) {
	a := &l15Adapter{}
	cs, err := StoreOpenClients(a, 3)
	if err != nil || len(cs) != 3 {
		t.Fatalf("%d clients, %v", len(cs), err)
	}
	if opens, _ := a.counts(); opens != 3 {
		t.Fatalf("opens %d", opens)
	}
	StoreCloseClients(cs)
}

// The window number in the key is how many windows have passed since the origin.
func TestP6xStoreWindowedLoopKeyWindow(t *testing.T) {
	a := &l15Adapter{}
	c, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	rec := &StoreMemoryRecorder{}
	ctx := StoreOpContext{Rec: rec, RetentionMs: 1000, OpTimeoutMs: 1000}
	origin := StoreClock()
	StoreWindowedLoop(c, "c0", "consume", ctx, "ns", 1e12, 3, 20, origin, origin+30, func(float64) float64 { return 0 })
	ops := rec.Ops()
	if len(ops) == 0 {
		t.Fatal("the loop ran no operation")
	}
	for _, o := range ops {
		if o.Key != "ns:consume:0:0" {
			t.Fatalf("key %q", o.Key)
		}
	}
}

// Client i of a concurrent run draws from the generator seeded with seed+i.
func TestP6xStoreConcurrentSeedsEachClientByIndex(t *testing.T) {
	a := &l15Adapter{}
	res, err := RunStoreConcurrent(a, "advance", StoreWorkloadOptions{Clients: 2, DurationMs: 60, Spread: 3, Values: 1_000_000, Seed: 5, Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	rnd := StorePrng(5 + 1)
	rnd(3)
	want := rnd(1_000_000)
	for _, o := range res.Ops {
		if o.Client == "c1" {
			if o.Lo != want {
				t.Fatalf("first value of c1 is %v, want %v", o.Lo, want)
			}
			return
		}
	}
	t.Fatal("c1 ran no operation")
}

func TestP6xStoreDurabilityNoteNamesTheRestart(t *testing.T) {
	r := &l15Restarting{l15Adapter: &l15Adapter{}}
	res, err := RunStoreDurability(r, "advance", StoreWorkloadOptions{})
	if err != nil || res.Note != "backend restarted between write and read" {
		t.Fatalf("%q %v", res.Note, err)
	}
	res, err = RunStoreDurability(&l15Adapter{}, "advance", StoreWorkloadOptions{})
	if err != nil || res.Note != "no Restart hook: clients closed and re-opened only" {
		t.Fatalf("%q %v", res.Note, err)
	}
}

func TestP6xStoreDetectKindsClosesItsClient(t *testing.T) {
	a := &l15Adapter{}
	if _, err := StoreDetectKinds(a); err != nil {
		t.Fatal(err)
	}
	if opens, closes := a.counts(); opens != 1 || closes != 1 {
		t.Fatalf("opens %d closes %d", opens, closes)
	}
}

// A horizon equal to now is allowed, an infinite one is refused with an infinite now, and a fresh key is consumable at now 0.
func TestP6xStoreDurableConsumeHorizons(t *testing.T) {
	a, err := StoreDurableFileAdapter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := l4cStoreOpen(t, a)
	if !l4cConsume(t, c, "eq", 7, 7) {
		t.Fatal("a horizon equal to now is allowed")
	}
	if l4cConsume(t, c, "eq", 7, 7) {
		t.Fatal("a key whose horizon equals now is still live")
	}
	if !l4cConsume(t, c, "zero", 5, 0) {
		t.Fatal("a fresh key is consumable at now 0")
	}
	if _, err := c.(StoreConsumer).ConsumeOnce("inf", math.Inf(1), math.Inf(1)); err == nil {
		t.Fatal("an infinite now is refused")
	}
}

// The bad adapters share the boundaries: a horizon equal to now is live, a fresh key is consumable at now 0, and a first counter of -1 is accepted.
func TestP6xStoreBadAdapterBoundaries(t *testing.T) {
	for name, a := range map[string]StoreAdapter{"read-then-write": StoreReadThenWriteAdapter(), "evicting": StoreEvictingAdapter(8)} {
		c := l4cStoreOpen(t, a)
		if !l4cConsume(t, c, "k", 10, 0) {
			t.Fatalf("%s: first consume", name)
		}
		if l4cConsume(t, c, "k", 10, 10) {
			t.Fatalf("%s: a horizon equal to now is live", name)
		}
		if !l4cConsume(t, c, "fresh", 5, 0) {
			t.Fatalf("%s: a fresh key is consumable at now 0", name)
		}
	}
	c := l4cStoreOpen(t, StoreReadThenWriteAdapter())
	if !l4cAdvance(t, c, "n", -1) {
		t.Fatal("a first counter below zero is accepted")
	}
}

// After a restart the volatile adapter's fresh store is unbounded: it forgets nothing it was just given.
func TestP6xStoreVolatileRestartStoreIsUnbounded(t *testing.T) {
	a := StoreVolatileAdapter()
	r, ok := a.(StoreRestarter)
	if !ok {
		t.Fatal("the volatile adapter restarts")
	}
	if err := r.Restart(); err != nil {
		t.Fatal(err)
	}
	c := l4cStoreOpen(t, a)
	for _, k := range []string{"a", "b", "c"} {
		if !l4cConsume(t, c, k, 1_000_000_000_000_000, 0) {
			t.Fatalf("fresh key %s", k)
		}
	}
	if l4cConsume(t, c, "a", 1_000_000_000_000_000, 0) {
		t.Fatal("a live key stays consumed after a restart as it does before one")
	}
}

func TestP6xStoreEvictingCapacityOption(t *testing.T) {
	a, err := StoreLoadAdapter("builtin:bad-evicting", map[string]string{"capacity": "5"})
	if err != nil || !strings.Contains(a.Name(), "capacity 5,") {
		t.Fatalf("%v %v", a, err)
	}
	a, err = StoreLoadAdapter("builtin:bad-evicting", nil)
	if err != nil || !strings.Contains(a.Name(), "capacity 64,") {
		t.Fatalf("%v %v", a, err)
	}
	if _, err = StoreLoadAdapter("builtin:bad-evicting", map[string]string{"capacity": "many"}); err == nil || err.Error() != "capacity must be an integer" {
		t.Fatalf("%v", err)
	}
}

// ---- the crash harness ------------------------------------------------------------------------------------------------------

func p6xWorkerTrue(t *testing.T) string {
	t.Helper()
	tr, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true command")
	}
	return tr
}

func TestP6xCrashReturnsAnInitialSpawnError(t *testing.T) {
	_, err := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 50, Seed: 9},
		Worker: []string{filepath.Join(t.TempDir(), "no-such-worker")}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Dir: t.TempDir()})
	if err == nil {
		t.Fatal("a worker that cannot start is an error")
	}
}

func TestP6xCrashReturnsTheControlAdapterError(t *testing.T) {
	_, err := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 50, Seed: 9},
		Worker: []string{p6xWorkerTrue(t)}, Processes: 1, KillEvery: -1, Adapter: "builtin:p6x-nope", Dir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "unknown built-in adapter 'p6x-nope'") {
		t.Fatalf("%v", err)
	}
}

func TestP6xCrashReturnsAHistoryGlobError(t *testing.T) {
	_, err := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 50, Seed: 9},
		Worker: []string{p6xWorkerTrue(t)}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Dir: filepath.Join(t.TempDir(), "a[b")})
	if err == nil {
		t.Fatal("an unreadable history pattern is an error")
	}
}

func TestP6xCrashReturnsAHistoryReadError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "h-zz.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 50, Seed: 9},
		Worker: []string{p6xWorkerTrue(t)}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Dir: dir})
	if err == nil {
		t.Fatal("a history file that cannot be read is an error")
	}
}

// A worker's standard error goes to the harness's standard error.
func TestP6xCrashWorkerStderrIsForwarded(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh command")
	}
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = f
	_, rerr := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 50, Seed: 9},
		Worker: []string{sh, "-c", "echo p6x-marker >&2", "sh"}, Processes: 1, KillEvery: -1, NoBackendCrash: true, Dir: t.TempDir()})
	os.Stderr = saved
	_ = f.Close()
	if rerr != nil {
		t.Fatal(rerr)
	}
	b, err := os.ReadFile(f.Name())
	if err != nil || !strings.Contains(string(b), "p6x-marker") {
		t.Fatalf("stderr %q %v", b, err)
	}
}

type p6xFailingCtl struct {
	crashErr, restartErr error
}

func (c *p6xFailingCtl) Name() string                    { return "p6x-ctl" }
func (c *p6xFailingCtl) Capabilities() StoreCapabilities { return StoreCapabilities{} }
func (c *p6xFailingCtl) Open() (StoreClient, error)      { return &l15Client{&l15Adapter{}}, nil }
func (c *p6xFailingCtl) Crash() error                    { return c.crashErr }
func (c *p6xFailingCtl) Restart() error                  { return c.restartErr }

// A failing backend crash, and a failing restart after it, are the run's error.
func TestP6xCrashReturnsTheBackendCrashAndRestartErrors(t *testing.T) {
	for name, ctl := range map[string]*p6xFailingCtl{"crash": {crashErr: errors.New("p6x: crash refused")}, "restart": {restartErr: errors.New("p6x: restart refused")}} {
		reg := "p6x-ctl-" + name
		ctl := ctl
		StoreRegisterAdapter(reg, func(map[string]string) (StoreAdapter, error) { return ctl, nil })
		_, err := RunStoreCrash("consume", StoreCrashOptions{StoreWorkloadOptions: StoreWorkloadOptions{DurationMs: 2000, Seed: 9},
			Worker: []string{p6xWorkerTrue(t)}, Processes: 1, Adapter: reg, Dir: t.TempDir()})
		want := "p6x: " + name + " refused"
		if err == nil || err.Error() != want {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A burst runs exactly Rounds rounds, every client firing at that round's one key.
func TestP6xStoreBurstRunsEveryRoundOnce(t *testing.T) {
	res, err := RunStoreBurst(&l15Adapter{}, "consume", StoreWorkloadOptions{Clients: 2, Rounds: 3, Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	perKey := map[string]int{}
	for _, op := range res.Ops {
		perKey[op.Key]++
	}
	if len(res.Ops) != 6 || len(perKey) != 3 || perKey["ns:consume:burst:0"] != 2 || perKey["ns:consume:burst:2"] != 2 {
		t.Fatalf("%d ops over %v", len(res.Ops), perKey)
	}
}
