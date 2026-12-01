package pca

import "testing"

// A zero timeout settles an open record as soon as any time has passed since it started.
func TestN7xSettleStaleZeroTimeoutSettles(t *testing.T) {
	st := NewMemoryOperationStore()
	p := OperationRecord{ID: "z", State: OpPending, StartedAt: 10}
	if _, _, err := st.Create(p); err != nil {
		t.Fatal(err)
	}
	got, err := settleStale(st, p, 11, 0)
	if err != nil || got.State != OpAborted {
		t.Fatalf("zero timeout: %+v %v", got, err)
	}
}
