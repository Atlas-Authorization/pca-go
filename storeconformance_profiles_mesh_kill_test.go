package pca

import (
	"errors"
	"strings"
	"testing"
)

// A configurable in-memory witness store and engine: each knob makes exactly one case of the mesh-witness profile fail (or keeps a
// case passing that a mutated profile would fail), so the report of that case is the observable.

type kmeshStore struct {
	st       map[string]any
	damaged  bool
	noCopy   bool
	rejectIf func(norm map[string]any) bool
}

func (s *kmeshStore) Load() (map[string]any, error) {
	if s.damaged {
		return nil, errors.New("damaged")
	}
	if s.st == nil {
		return nil, nil
	}
	return profNorm(s.st).(map[string]any), nil
}

func (s *kmeshStore) Save(st map[string]any) error {
	if s.rejectIf != nil && s.rejectIf(profNorm(st).(map[string]any)) {
		return errors.New("rejected")
	}
	if s.noCopy {
		s.st = st
		return nil
	}
	s.st = profNorm(st).(map[string]any)
	return nil
}

func kmeshHead(norm map[string]any) map[string]any {
	seen, _ := norm["seen"].([]any)
	if len(seen) == 0 {
		return nil
	}
	e, _ := seen[0].(map[string]any)
	h, _ := e["head"].(map[string]any)
	return h
}

func kmeshAdapter(mk func() *kmeshStore, made *[]*kmeshStore, reopen, damage bool) MeshWitnessStoreAdapter {
	a := MeshWitnessStoreAdapter{Name: "kmesh", Make: func() (MeshWitnessStateStore, error) {
		s := mk()
		if made != nil {
			*made = append(*made, s)
		}
		return s, nil
	}}
	if reopen {
		a.Reopen = func(prev MeshWitnessStateStore) (MeshWitnessStateStore, error) { return prev, nil }
	}
	if damage {
		a.Damage = func(s MeshWitnessStateStore) error {
			k := s.(*kmeshStore)
			if k.st == nil {
				return errors.New("nothing to damage")
			}
			k.damaged = true
			return nil
		}
	}
	return a
}

func kmeshPlain() *kmeshStore { return &kmeshStore{} }

type kmeshCfg struct {
	monotonic, cosigMaps, dropCosigs, swallowAll, swallowSingle, dirty, junk bool
	msg                                                                       string
}

type kmeshEngine struct {
	inner MeshWitnessEngine
	cfg   kmeshCfg
	made  *[]*kmeshStore
}

type kmeshW struct {
	MeshWitnessHandle
	dirty bool
}

func (w *kmeshW) ExportState() map[string]any {
	st := w.MeshWitnessHandle.ExportState()
	if !w.dirty {
		return st
	}
	out := map[string]any{"dirty": true}
	for k, v := range st {
		out[k] = v
	}
	return out
}

func (e *kmeshEngine) NewWitness(label string, store MeshWitnessStateStore) (MeshWitnessHandle, error) {
	h, err := e.inner.NewWitness(label, store)
	if err != nil {
		return nil, err
	}
	return &kmeshW{MeshWitnessHandle: h}, nil
}

func (e *kmeshEngine) NewDomain(id, label string) MeshDomainHandle {
	return &kmeshDom{inner: e.inner.NewDomain(id, label), eng: e}
}

type kmeshDom struct {
	inner   MeshDomainHandle
	eng     *kmeshEngine
	records int
	last    int64
}

func (d *kmeshDom) ID() string { return d.inner.ID() }
func (d *kmeshDom) Record(label string) {
	d.records++
	d.inner.Record(label)
}

func (d *kmeshDom) PublishHead(ws []MeshWitnessHandle, now int64) (map[string]any, error) {
	cfg := d.eng.cfg
	if cfg.monotonic && now < d.last {
		return nil, errors.New("time went backwards")
	}
	raw := make([]MeshWitnessHandle, len(ws))
	for i, w := range ws {
		raw[i] = w
		if k, ok := w.(*kmeshW); ok {
			raw[i] = k.MeshWitnessHandle
		}
	}
	r, err := d.inner.PublishHead(raw, now)
	if err != nil {
		for _, w := range ws {
			if k, ok := w.(*kmeshW); ok && cfg.dirty {
				k.dirty = true
			}
		}
		if cfg.junk && d.eng.made != nil && len(*d.eng.made) > 0 {
			(*d.eng.made)[len(*d.eng.made)-1].st = map[string]any{"junk": true}
		}
		if cfg.swallowAll || (cfg.swallowSingle && d.records == 1) {
			return map[string]any{"head": nil, "cosigs": []any{}}, nil
		}
		if cfg.msg != "" {
			return nil, errors.New(cfg.msg)
		}
		return nil, err
	}
	d.last = now
	if cfg.cosigMaps {
		if c, ok := r["cosigs"].([]any); ok {
			ms := []map[string]any{}
			for _, x := range c {
				m, _ := x.(map[string]any)
				ms = append(ms, m)
			}
			r["cosigs"] = ms
		}
	}
	if cfg.dropCosigs {
		delete(r, "cosigs")
	}
	return r, nil
}

const (
	kmeshNLater    = "a later save replaces the earlier one"
	kmeshNCopySave = "save keeps its own copy: changing the argument afterwards does not change the store"
	kmeshNFailSave = "a failed save refuses the cosignature and leaves the witness unchanged"
	kmeshNRestart  = "a restarted witness remembers what it cosigned: it refuses a fork and a rollback"
	kmeshNDamage   = "damaged storage makes load throw, so a witness never starts empty over it"
)

func kmeshRun(a MeshWitnessStoreAdapter, e MeshWitnessEngine) ConformanceReport {
	return RunMeshWitnessStoreConformance(a, e)
}

func kmeshCheck(t *testing.T, rep ConformanceReport, name string) ConformanceCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %v", name, rep)
	return ConformanceCheck{}
}

func kmeshDriven(cfg kmeshCfg) (MeshWitnessStoreAdapter, *kmeshEngine) {
	made := &[]*kmeshStore{}
	return kmeshAdapter(kmeshPlain, made, true, true), &kmeshEngine{inner: NewMeshWitnessEngine(), cfg: cfg, made: made}
}

func TestKillMeshProfileControlsPass(t *testing.T) {
	for name, cfg := range map[string]kmeshCfg{"plain": {}, "monotonic": {monotonic: true}, "cosig maps": {cosigMaps: true}} {
		a, e := kmeshDriven(cfg)
		if rep := kmeshRun(a, e); !rep.OK() {
			t.Fatalf("%s: %v", name, rep)
		}
	}
}

func TestKillMeshProfileCosigCounting(t *testing.T) {
	// a cosigs list typed as maps counts; a missing list counts as zero (the case then fails)
	a, e := kmeshDriven(kmeshCfg{dropCosigs: true})
	rep := kmeshRun(a, e)
	if c := kmeshCheck(t, rep, kmeshNFailSave); c.Status != "fail" {
		t.Fatalf("%+v", c)
	}
	if c := kmeshCheck(t, rep, kmeshNRestart); c.Status != "fail" {
		t.Fatalf("%+v", c)
	}
}

func TestKillMeshProfileFailedSaveCase(t *testing.T) {
	a, e := kmeshDriven(kmeshCfg{swallowAll: true})
	if c := kmeshCheck(t, kmeshRun(a, e), kmeshNFailSave); c.Status != "fail" || !strings.Contains(c.Note, "a failed save must refuse the cosignature") {
		t.Fatalf("%+v", c)
	}
	a, e = kmeshDriven(kmeshCfg{msg: "some other failure"})
	if c := kmeshCheck(t, kmeshRun(a, e), kmeshNFailSave); c.Status != "fail" {
		t.Fatalf("the persist failure message is part of the contract: %+v", c)
	}
	a, e = kmeshDriven(kmeshCfg{dirty: true})
	if c := kmeshCheck(t, kmeshRun(a, e), kmeshNFailSave); c.Status != "fail" {
		t.Fatalf("a witness that changed on a failed save passed: %+v", c)
	}
	a, e = kmeshDriven(kmeshCfg{junk: true})
	if c := kmeshCheck(t, kmeshRun(a, e), kmeshNFailSave); c.Status != "fail" {
		t.Fatalf("a store that changed on a failed save passed: %+v", c)
	}
}

func TestKillMeshProfileRollbackMustBeRefused(t *testing.T) {
	a, e := kmeshDriven(kmeshCfg{swallowSingle: true})
	if c := kmeshCheck(t, kmeshRun(a, e), kmeshNRestart); c.Status != "fail" {
		t.Fatalf("a witness that cosigned a rollback passed: %+v", c)
	}
}

func TestKillMeshProfileStoreSemantics(t *testing.T) {
	// a store that keeps the caller's map fails the copy case
	a := kmeshAdapter(func() *kmeshStore { return &kmeshStore{noCopy: true} }, nil, false, false)
	if c := kmeshCheck(t, kmeshRun(a, nil), kmeshNCopySave); c.Status != "fail" {
		t.Fatalf("%+v", c)
	}
	// the profile's own state uses size 0 and rev_size 0, timestamps 1..3: a store that refuses any other value still passes
	picky := map[string]func(map[string]any) bool{
		"size 1":     func(n map[string]any) bool { h := kmeshHead(n); return h != nil && h["size"] == float64(1) },
		"rev_size 1": func(n map[string]any) bool { h := kmeshHead(n); return h != nil && h["rev_size"] == float64(1) },
		"ts 0":       func(n map[string]any) bool { h := kmeshHead(n); return h != nil && h["timestamp"] == float64(0) },
	}
	for name, reject := range picky {
		rej := reject
		a := kmeshAdapter(func() *kmeshStore { return &kmeshStore{rejectIf: rej} }, nil, true, true)
		if rep := kmeshRun(a, nil); !rep.OK() {
			t.Fatalf("%s: %v", name, rep)
		}
	}
	// the damage case without an engine saves state 1 (never 2)
	rej2 := func(n map[string]any) bool { h := kmeshHead(n); return h != nil && h["timestamp"] == float64(2) }
	a = kmeshAdapter(func() *kmeshStore { return &kmeshStore{rejectIf: rej2} }, nil, true, true)
	if c := kmeshCheck(t, kmeshRun(a, nil), kmeshNDamage); c.Status != "pass" {
		t.Fatalf("%+v", c)
	}
	if c := kmeshCheck(t, kmeshRun(a, nil), kmeshNLater); c.Status != "fail" {
		t.Fatalf("the later-save case saves state 2: %+v", c)
	}
}

func TestKillMeshProfileDamageCase(t *testing.T) {
	// without an engine: the state is saved, the storage damaged, and load must then fail
	a := kmeshAdapter(kmeshPlain, nil, false, true)
	if c := kmeshCheck(t, kmeshRun(a, nil), kmeshNDamage); c.Status != "pass" {
		t.Fatalf("%+v", c)
	}
	// with an engine the state saved is the witness's own, which a store holding only the profile's placeholder state refuses
	refuse := func(n map[string]any) bool { h := kmeshHead(n); return h != nil && h["root"] == "" }
	a = kmeshAdapter(func() *kmeshStore { return &kmeshStore{rejectIf: refuse} }, nil, false, true)
	if c := kmeshCheck(t, kmeshRun(a, NewMeshWitnessEngine()), kmeshNDamage); c.Status != "pass" {
		t.Fatalf("%+v", c)
	}
}

func TestKillMeshProfileRunnerEdges(t *testing.T) {
	rep := RunMeshWitnessStoreConformance(MeshWitnessStoreAdapter{Name: "none"}, nil)
	if rep.OK() || len(rep.Checks) != 1 || rep.Checks[0].Name != "configuration" || rep.Checks[0].Note != "Make is required" {
		t.Fatalf("%+v", rep)
	}
	if err := runMeshCase(MeshWitnessStoreCase{Run: func() { pFail("expected thing") }}); err == nil || err.Error() != "expected thing" {
		t.Fatalf("%v", err)
	}
	if err := runMeshCase(MeshWitnessStoreCase{Run: func() { panic("boom") }}); err == nil || err.Error() != "panic: boom" {
		t.Fatalf("%v", err)
	}
	if err := runMeshCase(MeshWitnessStoreCase{Run: func() {}}); err != nil {
		t.Fatalf("%v", err)
	}
}
