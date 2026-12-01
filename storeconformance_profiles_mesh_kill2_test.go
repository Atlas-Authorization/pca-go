package pca

import "testing"

// n6z: an engine double that records every Record label and every publish time the profile drives, and can lie about LastSeen.

type n6zRec struct {
	labels map[string]int
	times  map[int64]int
}

type n6zEngine struct {
	inner      MeshWitnessEngine
	rec        *n6zRec
	zeroLastSz bool
}

type n6zW struct {
	MeshWitnessHandle
	zero bool
}

func (w *n6zW) LastSeen(id string) map[string]any {
	m := w.MeshWitnessHandle.LastSeen(id)
	if m == nil || !w.zero {
		return m
	}
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	out["size"] = 0
	return out
}

func (e *n6zEngine) NewWitness(label string, store MeshWitnessStateStore) (MeshWitnessHandle, error) {
	h, err := e.inner.NewWitness(label, store)
	if err != nil {
		return nil, err
	}
	return &n6zW{MeshWitnessHandle: h, zero: e.zeroLastSz}, nil
}

func (e *n6zEngine) NewDomain(id, label string) MeshDomainHandle {
	return &n6zDom{inner: e.inner.NewDomain(id, label), rec: e.rec}
}

type n6zDom struct {
	inner MeshDomainHandle
	rec   *n6zRec
}

func (d *n6zDom) ID() string { return d.inner.ID() }
func (d *n6zDom) Record(label string) {
	d.rec.labels[label]++
	d.inner.Record(label)
}

func (d *n6zDom) PublishHead(ws []MeshWitnessHandle, now int64) (map[string]any, error) {
	d.rec.times[now]++
	raw := make([]MeshWitnessHandle, len(ws))
	for i, w := range ws {
		raw[i] = w
		if k, ok := w.(*n6zW); ok {
			raw[i] = k.MeshWitnessHandle
		}
	}
	return d.inner.PublishHead(raw, now)
}

func n6zNewEngine(zero bool) *n6zEngine {
	return &n6zEngine{inner: NewMeshWitnessEngine(), rec: &n6zRec{labels: map[string]int{}, times: map[int64]int{}}, zeroLastSz: zero}
}

func TestN6zMeshProfileDrivesExactTimesAndRecords(t *testing.T) {
	e := n6zNewEngine(false)
	rep := RunMeshWitnessStoreConformance(kmeshAdapter(kmeshPlain, nil, true, true), e)
	if !rep.OK() {
		t.Fatalf("%v", rep)
	}
	wantTimes := map[int64]int{1000: 4, 2000: 3, 3000: 3}
	if len(e.rec.times) != len(wantTimes) {
		t.Fatalf("publish times %v, want %v", e.rec.times, wantTimes)
	}
	for k, v := range wantTimes {
		if e.rec.times[k] != v {
			t.Fatalf("publish times %v, want %v", e.rec.times, wantTimes)
		}
	}
	wantLabels := map[string]int{"a": 5, "x": 3, "b": 2, "y": 1, "z": 1}
	if len(e.rec.labels) != len(wantLabels) {
		t.Fatalf("records %v, want %v", e.rec.labels, wantLabels)
	}
	for k, v := range wantLabels {
		if e.rec.labels[k] != v {
			t.Fatalf("records %v, want %v", e.rec.labels, wantLabels)
		}
	}
}

func TestN6zMeshProfileReopenMustKeepState(t *testing.T) {
	a := kmeshAdapter(kmeshPlain, nil, false, false)
	a.Reopen = func(prev MeshWitnessStateStore) (MeshWitnessStateStore, error) { return &kmeshStore{}, nil }
	if c := kmeshCheck(t, RunMeshWitnessStoreConformance(a, nil), "state survives reopening the store"); c.Status != "fail" {
		t.Fatalf("a store that forgot across a reopen passed: %+v", c)
	}
}

func TestN6zMeshProfileRestartedWitnessMustRememberSize(t *testing.T) {
	e := n6zNewEngine(true)
	rep := RunMeshWitnessStoreConformance(kmeshAdapter(kmeshPlain, nil, true, true), e)
	if c := kmeshCheck(t, rep, kmeshNRestart); c.Status != "fail" {
		t.Fatalf("a restarted witness reporting a wrong remembered size passed: %+v", c)
	}
}
