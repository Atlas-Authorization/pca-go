package pca

import "testing"

type p1xMeshStore struct {
	st                             map[string]any
	ignoreSave, keepFirst, liveLoad bool
}

func (s *p1xMeshStore) Load() (map[string]any, error) {
	if s.st == nil {
		return nil, nil
	}
	if s.liveLoad {
		return s.st, nil
	}
	return profNorm(s.st).(map[string]any), nil
}

func (s *p1xMeshStore) Save(st map[string]any) error {
	if s.ignoreSave || (s.keepFirst && s.st != nil) {
		return nil
	}
	s.st = profNorm(st).(map[string]any)
	return nil
}

func p1xMeshRun(t *testing.T, mk func() *p1xMeshStore, name string) ConformanceCheck {
	t.Helper()
	a := MeshWitnessStoreAdapter{Name: "p1x", Make: func() (MeshWitnessStateStore, error) { return mk(), nil }}
	return kmeshCheck(t, RunMeshWitnessStoreConformance(a, nil), name)
}

func TestP1xMeshProfileStoreMustReturnWhatWasSaved(t *testing.T) {
	const name = "save then load returns the same state"
	if c := p1xMeshRun(t, func() *p1xMeshStore { return &p1xMeshStore{} }, name); c.Status != "pass" {
		t.Fatalf("control: %+v", c)
	}
	if c := p1xMeshRun(t, func() *p1xMeshStore { return &p1xMeshStore{ignoreSave: true} }, name); c.Status != "fail" {
		t.Fatalf("a store that forgets what it saved passed: %+v", c)
	}
}

func TestP1xMeshProfileLaterSaveMustReplace(t *testing.T) {
	if c := p1xMeshRun(t, func() *p1xMeshStore { return &p1xMeshStore{keepFirst: true} }, kmeshNLater); c.Status != "fail" {
		t.Fatalf("a store that keeps its first state passed: %+v", c)
	}
}

func TestP1xMeshProfileLoadMustReturnACopy(t *testing.T) {
	const name = "load returns a copy: changing it does not change the store"
	if c := p1xMeshRun(t, func() *p1xMeshStore { return &p1xMeshStore{} }, name); c.Status != "pass" {
		t.Fatalf("control: %+v", c)
	}
	if c := p1xMeshRun(t, func() *p1xMeshStore { return &p1xMeshStore{liveLoad: true} }, name); c.Status != "fail" {
		t.Fatalf("a store whose load hands out its own map passed: %+v", c)
	}
}

// p1xLenientEngine builds witnesses over no storage at all, so it never notices damaged storage.
type p1xLenientEngine struct{ inner MeshWitnessEngine }

func (e *p1xLenientEngine) NewWitness(label string, _ MeshWitnessStateStore) (MeshWitnessHandle, error) {
	return e.inner.NewWitness(label, nil)
}

func (e *p1xLenientEngine) NewDomain(id, label string) MeshDomainHandle { return e.inner.NewDomain(id, label) }

func TestP1xMeshProfileWitnessMustNotStartOverDamagedStorage(t *testing.T) {
	a := kmeshAdapter(kmeshPlain, nil, false, true)
	if c := kmeshCheck(t, kmeshRun(a, NewMeshWitnessEngine()), kmeshNDamage); c.Status != "pass" {
		t.Fatalf("control: %+v", c)
	}
	if c := kmeshCheck(t, kmeshRun(a, &p1xLenientEngine{inner: NewMeshWitnessEngine()}), kmeshNDamage); c.Status != "fail" {
		t.Fatalf("a witness that started over damaged storage passed: %+v", c)
	}
}
