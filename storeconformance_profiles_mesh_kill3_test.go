package pca

import "testing"

func TestM4xMeshProfileFreshStoreMustLoadNothing(t *testing.T) {
	a := kmeshAdapter(func() *kmeshStore {
		return &kmeshStore{st: map[string]any{"seen": []any{}, "x": "leftover"}}
	}, nil, false, false)
	if c := kmeshCheck(t, kmeshRun(a, nil), "a fresh store loads nothing"); c.Status != "fail" {
		t.Fatalf("a store that is not empty when new passed: %+v", c)
	}
	if c := kmeshCheck(t, kmeshRun(kmeshAdapter(kmeshPlain, nil, false, false), nil), "a fresh store loads nothing"); c.Status != "pass" {
		t.Fatalf("%+v", c)
	}
}
