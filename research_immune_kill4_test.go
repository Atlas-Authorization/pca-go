package pca

import (
	"encoding/json"
	"errors"
	"testing"
)

var errP5xBoom = errors.New("boom")

// p5xFailKV is an AtomicKV whose Get returns a fixed answer and whose Update fails without running the callback.
type p5xFailKV struct {
	val    []byte
	ok     bool
	getErr error
	updErr error
}

func (k *p5xFailKV) Get(string) ([]byte, bool, error) { return k.val, k.ok, k.getErr }
func (k *p5xFailKV) Update(string, func([]byte) []byte) error { return k.updErr }

// p5xRetryKV calls the update callback once with first (and drops the result), then once for real, like an optimistic store.
type p5xRetryKV struct {
	inner *MemoryAtomicKV
	first []byte
}

func (k *p5xRetryKV) Get(key string) ([]byte, bool, error) { return k.inner.Get(key) }
func (k *p5xRetryKV) Update(key string, fn func([]byte) []byte) error {
	fn(k.first)
	return k.inner.Update(key, fn)
}

func p5xPut(t *testing.T, kv *MemoryAtomicKV, key, raw string) {
	t.Helper()
	if err := kv.Update(key, func([]byte) []byte { return []byte(raw) }); err != nil {
		t.Fatal(err)
	}
}

func TestP5xImmuneInitialStateStartsAtTimeZero(t *testing.T) {
	if jsF(InitialImmuneState()["lastAt"]) != 0 {
		t.Fatal("lastAt")
	}
}

func TestP5xImmuneDecayOneMillisecondDecays(t *testing.T) {
	got := immuneDecay(5, 1, 1000)
	if !(got < 5 && got > 4.99) {
		t.Fatalf("%v", got)
	}
}

func TestP5xImmuneObserveDecayOnlyWhenSeededAndNeverBackwards(t *testing.T) {
	// an unseeded state has no time origin: the counters do not decay however late the first observation is
	s := ImmuneObserve(immuneKillState(8, 0, 0, 0, 0, 0), map[string]any{"r": jsNumber(0), "at": jsNumber(3600000)})
	immuneKillNear(t, "unseeded stepUps", s["stepUps"], 8)
	// an observation older than the last one counts as no time passed
	old := immuneKillState(8, 0, 0.5, 1, 0.5, 0)
	old["seeded"] = true
	old["lastAt"] = jsNumber(5000)
	s = ImmuneObserveWith(old, map[string]any{"r": jsNumber(0), "at": jsNumber(1000)}, ImmuneConfig{Alpha: 0.3, HalfLifeMs: 1, DriftZSat: 3, StepUpSat: 5, DenySat: 3})
	immuneKillNear(t, "backwards stepUps", s["stepUps"], 8)
	immuneKillNear(t, "backwards lastAt", s["lastAt"], 1000)
}

func TestP5xImmuneValidateLastAtUpperBound(t *testing.T) {
	s := immuneKillState(0, 0, 0, 0, 0, 0)
	s["lastAt"] = json.Number("9007199254740991")
	if bad := ValidateImmuneState(s); bad != "" {
		t.Fatal(bad)
	}
	s["lastAt"] = json.Number("9007199254740993")
	if bad := ValidateImmuneState(s); bad != "lastAt must be a finite non-negative time" {
		t.Fatalf("%q", bad)
	}
}

func TestP5xImmuneSame(t *testing.T) {
	if immuneSame(jsNumber(0), "x") || immuneSame("x", jsNumber(0)) {
		t.Fatal("a number is never the same as a non-number")
	}
	if immuneSame("a", "b") {
		t.Fatal("different strings")
	}
	if !immuneSame("a", "a") || !immuneSame(jsNumber(1), jsNumber(1)) || immuneSame(jsNumber(1), jsNumber(2)) {
		t.Fatal("equal values")
	}
}

func TestP5xImmuneAssertNoWidenSurfacesTheLookupError(t *testing.T) {
	noWeights := immuneKillBase(2, 0.3, 0.6)
	delete(noWeights, "weights")
	if err := ImmuneAssertNoWiden(noWeights, immuneKillBase(2, 0.3, 0.6)); err == nil || err.Error() != "base.weights missing" {
		t.Fatalf("%v", err)
	}
}

func TestP5xImmuneTighteningStatePolicyMustMatchTheAdaptation(t *testing.T) {
	key, base, p, opts := n4vTightening(t)
	// a validly signed, valid, tighter policy for the same state: the state digest matches but the policy is not the derived one
	c := n4vResign(t, key, p, "policy", immuneKillBase(7, 0.1, 0.2))
	if r := ApplyTightening(base, c, opts()); r["ok"] != true {
		t.Fatalf("fixture must be accepted without a state: %v", r)
	}
	o := opts()
	o["state"] = immuneKillState(10, 0, 0, 0, 0, 0)
	if r := ApplyTightening(base, c, o); r["ok"] != false || r["reason"] != "state-mismatch" {
		t.Fatalf("%v", r)
	}
	if r := ApplyTightening(base, p, o); r["ok"] != true {
		t.Fatalf("the derived policy is accepted: %v", r)
	}
}

func TestP5xImmuneStoreGetAndObserve(t *testing.T) {
	kv := NewMemoryAtomicKV()
	st := CreateImmuneStore(kv, "s")
	g, err := st.Get()
	if err != nil || g["seeded"] != false || jsF(g["lastAt"]) != 0 {
		t.Fatalf("%v %v", g, err)
	}
	o1, err := st.Observe(map[string]any{"r": jsNumber(0.5), "at": jsNumber(1000), "stepUp": true})
	if err != nil {
		t.Fatal(err)
	}
	immuneKillNear(t, "n1", rsMap(o1["baseline"])["n"], 1)
	immuneKillNear(t, "stepUps1", o1["stepUps"], 1)
	immuneKillNear(t, "lastAt1", o1["lastAt"], 1000)
	if o1["seeded"] != true {
		t.Fatal("seeded")
	}
	o2, err := st.Observe(map[string]any{"r": jsNumber(1), "at": jsNumber(1000 + 3600000), "denied": true})
	if err != nil {
		t.Fatal(err)
	}
	immuneKillNear(t, "n2", rsMap(o2["baseline"])["n"], 2)
	immuneKillNear(t, "ewma2", o2["ewma"], 0.65)
	immuneKillNear(t, "stepUps2", o2["stepUps"], 0.5)
	immuneKillNear(t, "denies2", o2["denies"], 1)
	g, err = st.Get()
	if err != nil {
		t.Fatal(err)
	}
	if _, isNum := g["ewma"].(json.Number); !isNum {
		t.Fatalf("stored numbers keep their lexeme: %T", g["ewma"])
	}
	immuneKillNear(t, "stored ewma", g["ewma"], 0.65)
	immuneKillNear(t, "stored n", rsMap(g["baseline"])["n"], 2)
}

func TestP5xImmuneStoreGetKeepsNumberLexemes(t *testing.T) {
	kv := NewMemoryAtomicKV()
	p5xPut(t, kv, "immune/state/x", `{"lastAt":9007199254740993}`)
	g, err := CreateImmuneStore(kv, "x").Get()
	if err != nil || g["lastAt"] != json.Number("9007199254740993") {
		t.Fatalf("%v %v", g["lastAt"], err)
	}
}

func TestP5xImmuneStoreGetRefusals(t *testing.T) {
	const want = "immune store: stored state is not an object"
	for _, raw := range []string{"not json", "[1]", `"s"`, "null"} {
		kv := NewMemoryAtomicKV()
		p5xPut(t, kv, "immune/state/x", raw)
		if g, err := CreateImmuneStore(kv, "x").Get(); err == nil || err.Error() != want || g != nil {
			t.Fatalf("%s: %v %v", raw, g, err)
		}
	}
	if g, err := CreateImmuneStore(&p5xFailKV{getErr: errP5xBoom}, "x").Get(); err != errP5xBoom || g != nil {
		t.Fatalf("%v %v", g, err)
	}
}

func TestP5xImmuneStoreObserveRefusesAnInvalidStoredState(t *testing.T) {
	kv := NewMemoryAtomicKV()
	const raw = `{"baseline":{"n":0,"mean":0,"m2":0},"ewma":2,"stepUps":0,"denies":0,"lastAt":0,"seeded":false}`
	p5xPut(t, kv, "immune/state/x", raw)
	out, err := CreateImmuneStore(kv, "x").Observe(map[string]any{"r": jsNumber(0.5)})
	if err == nil || err.Error() != "immune store: stored state invalid (ewma must be in [0, 1])" || out != nil {
		t.Fatalf("%v %v", out, err)
	}
	if b, _, _ := kv.Get("immune/state/x"); string(b) != raw {
		t.Fatalf("the stored state is left alone: %s", b)
	}
}

func TestP5xImmuneStoreObserveResetsAfterARetriedAttempt(t *testing.T) {
	kv := &p5xRetryKV{inner: NewMemoryAtomicKV(), first: []byte(`{"baseline":1}`)}
	out, err := CreateImmuneStore(kv, "x").Observe(map[string]any{"r": jsNumber(0.5), "at": jsNumber(7)})
	if err != nil {
		t.Fatalf("the failure of an earlier attempt must not outlive it: %v", err)
	}
	immuneKillNear(t, "lastAt", out["lastAt"], 7)
}

func TestP5xImmuneStoreObserveSurfacesUpdateError(t *testing.T) {
	out, err := CreateImmuneStore(&p5xFailKV{updErr: errP5xBoom}, "x").Observe(map[string]any{"r": jsNumber(0.5)})
	if err != errP5xBoom || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP5xImmuneStoreEpoch(t *testing.T) {
	kv := NewMemoryAtomicKV()
	st := CreateImmuneStore(kv, "x")
	if e, err := st.LastEpoch(); e != 0 || err != nil {
		t.Fatalf("%v %v", e, err)
	}
	_, base, p, opts := n4vTightening(t)
	o := opts()
	delete(o, "lastEpoch")
	r, err := st.Apply(base, p, o)
	if err != nil || r["ok"] != true || jsF(r["epoch"]) != 1 {
		t.Fatalf("%v %v", r, err)
	}
	if e, err := st.LastEpoch(); e != 1 || err != nil {
		t.Fatalf("%v %v", e, err)
	}
	r, err = st.Apply(base, p, o)
	if err != nil || r["ok"] != false || r["reason"] != "replayed-epoch" {
		t.Fatalf("%v %v", r, err)
	}
	if e, _ := st.LastEpoch(); e != 1 {
		t.Fatalf("a refused apply leaves the floor: %v", e)
	}
	p5xPut(t, kv, "immune/epoch/y", `"zz"`)
	if e, err := CreateImmuneStore(kv, "y").LastEpoch(); e != 0 || err != nil {
		t.Fatalf("a non-number floor reads as none: %v %v", e, err)
	}
}

func TestP5xImmuneStoreEpochErrors(t *testing.T) {
	if e, err := CreateImmuneStore(&p5xFailKV{ok: true, val: []byte("3"), getErr: errP5xBoom}, "x").LastEpoch(); err != errP5xBoom || e != 0 {
		t.Fatalf("%v %v", e, err)
	}
	_, base, p, opts := n4vTightening(t)
	if _, err := CreateImmuneStore(&p5xFailKV{updErr: errP5xBoom}, "x").Apply(base, p, opts()); err != errP5xBoom {
		t.Fatalf("%v", err)
	}
}
