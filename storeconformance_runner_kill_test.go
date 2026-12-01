package pca

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

func TestL4cStoreBase36(t *testing.T) {
	for n, want := range map[uint64]string{0: "0", 5: "5", 35: "z", 36: "10", 1295: "zz", 123456789: "21i3v9"} {
		if got := fmtBase36(n); got != want {
			t.Errorf("fmtBase36(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestL4cStoreRandomNamespaceShape(t *testing.T) {
	re := regexp.MustCompile(`^pcasc-[0-9a-z]+-[0-9a-f]{6}$`)
	for i := 0; i < 64; i++ {
		if ns := StoreRandomNamespace(); !re.MatchString(ns) {
			t.Fatalf("namespace %q", ns)
		}
	}
}

func TestL4cStoreDefaults(t *testing.T) {
	d := storeDefaultsOf(StoreWorkloadOptions{})
	if d.clients != 16 || d.spread != 3 || d.values != 20 || d.rounds != 20 || d.revisitKeys != 500 || d.durationMs != 2000 || d.windowMs != 5 ||
		d.retentionMs != 600000 || d.opTimeout != 5000 || d.namespace == "" || d.seed == 0 {
		t.Fatalf("%+v", d)
	}
	d = storeDefaultsOf(StoreWorkloadOptions{Clients: 1, Spread: 1, Values: 1, Rounds: 1, RevisitKeys: 1, DurationMs: 1, WindowMs: 1, RetentionMs: 1,
		OpTimeoutMs: 1, Namespace: "ns", Seed: 9})
	if d.clients != 1 || d.spread != 1 || d.values != 1 || d.rounds != 1 || d.revisitKeys != 1 || d.durationMs != 1 || d.windowMs != 1 ||
		d.retentionMs != 1 || d.opTimeout != 1 || d.namespace != "ns" || d.seed != 9 {
		t.Fatalf("a given value is kept: %+v", d)
	}
}

func TestL4cStoreSettlesAPanicAsUnknown(t *testing.T) {
	if got := StoreSettle(func() (bool, error) { panic("boom") }, 5000); got != "unknown" {
		t.Fatalf("got %q", got)
	}
	if got := StoreSettle(func() (bool, error) { return true, nil }, 5000); got != "true" {
		t.Fatalf("got %q", got)
	}
}

func TestL4cStorePerformNeedsTheOperationOnTheClient(t *testing.T) {
	ctx := StoreOpContext{Rec: &StoreMemoryRecorder{}, RetentionMs: 1000, OpTimeoutMs: 5000}
	advanceOnly := storeMakeClient(nil, func(string, float64) (bool, error) { return true, nil })
	consumeOnly := storeMakeClient(func(string, float64, float64) (bool, error) { return true, nil }, nil)
	if got := StorePerform(advanceOnly, "c", "consume", "k", 0, ctx); got != "unknown" {
		t.Fatalf("consume on an advance-only client: %q", got)
	}
	if got := StorePerform(consumeOnly, "c", "advance", "k", 1, ctx); got != "unknown" {
		t.Fatalf("advance on a consume-only client: %q", got)
	}
	if got := StorePerform(consumeOnly, "c", "consume", "k", 0, ctx); got != "true" {
		t.Fatalf("consume: %q", got)
	}
}

type l4cClosing struct{ closed *int32 }

func (c l4cClosing) Close() error { atomic.AddInt32(c.closed, 1); return nil }

type l4cFailingAdapter struct {
	opens  int
	failAt int
	closed int32
}

func (a *l4cFailingAdapter) Name() string                    { return "failing" }
func (a *l4cFailingAdapter) Capabilities() StoreCapabilities { return StoreCapabilities{} }
func (a *l4cFailingAdapter) Open() (StoreClient, error) {
	a.opens++
	if a.opens == a.failAt {
		return nil, errors.New("open failed")
	}
	return l4cClosing{&a.closed}, nil
}

func TestL4cStoreOpenClientsClosesWhatItOpenedOnFailure(t *testing.T) {
	a := &l4cFailingAdapter{failAt: 3}
	cs, err := StoreOpenClients(a, 5)
	if err == nil || err.Error() != "open failed" || cs != nil {
		t.Fatalf("%v %v", cs, err)
	}
	if n := atomic.LoadInt32(&a.closed); n != 2 {
		t.Fatalf("the two clients opened before the failure are closed, got %d", n)
	}
}

func TestL4cStoreCountUnknown(t *testing.T) {
	ops := []*StoreOp{{Res: "true"}, {Res: "unknown"}, {Res: "false"}, {Res: "unknown"}}
	if n := storeCountUnknown(ops); n != 2 {
		t.Fatalf("got %d", n)
	}
}

func TestL4cStoreClientKinds(t *testing.T) {
	consumeOnly := storeMakeClient(func(string, float64, float64) (bool, error) { return true, nil }, nil)
	if _, ok := consumeOnly.(StoreConsumer); !ok {
		t.Fatal("a consume-only client consumes")
	}
	if _, ok := consumeOnly.(StoreAdvancer); ok {
		t.Fatal("a consume-only client does not advance")
	}
}

func TestL4cStoreOnlyRestartableAdaptersAreRestarters(t *testing.T) {
	if _, ok := StoreInMemoryAdapter().(StoreRestarter); ok {
		t.Fatal("the in-memory adapter has no restart")
	}
	if _, ok := StoreVolatileAdapter().(StoreRestarter); !ok {
		t.Fatal("the volatile adapter restarts")
	}
}

func TestL4cStoreNumOf(t *testing.T) {
	if f, ok := storeNumOf(json.Number("7")); !ok || f != 7 {
		t.Fatalf("json number: %v %v", f, ok)
	}
	if _, ok := storeNumOf(json.Number("x")); ok {
		t.Fatal("a malformed json number is not a number")
	}
	if f, ok := storeNumOf(2.5); !ok || f != 2.5 {
		t.Fatalf("float: %v %v", f, ok)
	}
	if f, ok := storeNumOf("7"); ok || f != 0 {
		t.Fatalf("string: %v %v", f, ok)
	}
}

func l4cStoreOpen(t *testing.T, a StoreAdapter) StoreClient {
	t.Helper()
	c, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func l4cConsume(t *testing.T, c StoreClient, k string, retain, now float64) bool {
	t.Helper()
	ok, err := c.(StoreConsumer).ConsumeOnce(k, retain, now)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func l4cAdvance(t *testing.T, c StoreClient, k string, v float64) bool {
	t.Helper()
	ok, err := c.(StoreAdvancer).Advance(k, v)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func l4cConsumeSemantics(t *testing.T, label string, c StoreClient) {
	t.Helper()
	if !l4cConsume(t, c, "k", 10, 5) {
		t.Fatalf("%s: first consume", label)
	}
	if l4cConsume(t, c, "k", 10, 5) {
		t.Fatalf("%s: a live key is consumed once", label)
	}
	if !l4cConsume(t, c, "k", 30, 11) {
		t.Fatalf("%s: an expired key can be consumed again", label)
	}
}

func TestL4cStoreReadThenWriteAdapterSemantics(t *testing.T) {
	c := l4cStoreOpen(t, StoreReadThenWriteAdapter())
	l4cConsumeSemantics(t, "read-then-write", c)
	if !l4cAdvance(t, c, "s", 5) || l4cAdvance(t, c, "s", 5) || !l4cAdvance(t, c, "s", 6) {
		t.Fatal("a counter advances only upward")
	}
}

func TestL4cStoreEvictingAdapterSemantics(t *testing.T) {
	a := StoreEvictingAdapter(0)
	if !strings.Contains(a.Name(), "capacity 64,") {
		t.Fatalf("the default capacity is 64: %q", a.Name())
	}
	l4cConsumeSemantics(t, "evicting", l4cStoreOpen(t, a))
	c := l4cStoreOpen(t, StoreEvictingAdapter(1))
	if !l4cConsume(t, c, "a", 10, 0) || !l4cConsume(t, c, "b", 10, 0) {
		t.Fatal("two fresh keys")
	}
	if !l4cConsume(t, c, "a", 10, 0) {
		t.Fatal("a capacity of one evicts the older key, so it is consumable again")
	}

	// capacity 2: the oldest record is the one evicted, and a re-set key keeps one slot
	c = l4cStoreOpen(t, StoreEvictingAdapter(2))
	for _, k := range []string{"a", "b", "c"} {
		if !l4cConsume(t, c, k, 10, 0) {
			t.Fatalf("fresh key %s", k)
		}
	}
	if !l4cConsume(t, c, "a", 10, 0) {
		t.Fatal("the oldest key (a) was evicted, so it is consumable again")
	}
	c = l4cStoreOpen(t, StoreEvictingAdapter(2))
	want := []bool{true, true, true, true, true, false, true}
	steps := []struct {
		k string
		v float64
	}{{"a", 1}, {"a", 2}, {"b", 1}, {"c", 1}, {"a", 1}, {"a", 1}, {"b", 1}}
	for i, s := range steps {
		if got := l4cAdvance(t, c, s.k, s.v); got != want[i] {
			t.Fatalf("step %d (%s %v): got %v, want %v", i, s.k, s.v, got, want[i])
		}
	}
	z := l4cStoreOpen(t, StoreEvictingAdapter(4))
	if !l4cAdvance(t, z, "z", 0) || l4cAdvance(t, z, "z", 0) {
		t.Fatal("a counter of 0 is accepted once")
	}
}

func TestL4cStoreNonStrictCounterAcceptsAnEqualValue(t *testing.T) {
	c := l4cStoreOpen(t, StoreNonStrictCounterAdapter())
	if !l4cAdvance(t, c, "n", -1) {
		t.Fatal("a first value below zero is accepted")
	}
	if !l4cAdvance(t, c, "a", 5) || l4cAdvance(t, c, "a", 3) || !l4cAdvance(t, c, "a", 5) {
		t.Fatal("equal accepted, lower refused")
	}
}

func TestL4cStoreDurableFileAdapterSemantics(t *testing.T) {
	a, err := StoreDurableFileAdapter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := l4cStoreOpen(t, a)
	l4cConsumeSemantics(t, "durable", c)
	if !l4cAdvance(t, c, "s", 5) || l4cAdvance(t, c, "s", 5) || !l4cAdvance(t, c, "s", 6) {
		t.Fatal("a counter advances only upward")
	}
	if l4cConsume(t, c, "k", 30, 12) {
		t.Fatal("the extended horizon is still live")
	}
	if _, err := c.(StoreConsumer).ConsumeOnce("bad", 1, 5); err == nil {
		t.Fatal("a horizon before now is refused")
	}
}

func TestL4cStoreDurableFileAdapterMakesATempDir(t *testing.T) {
	a, err := StoreDurableFileAdapter("")
	if err != nil || a == nil {
		t.Fatalf("%v %v", a, err)
	}
	if !strings.Contains(a.Name(), "pcasc-durable-") {
		t.Fatalf("name %q", a.Name())
	}
}
