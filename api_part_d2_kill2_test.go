package pca

import "testing"

func TestN2xSetStatusChangesOnlyTheMatchingEvent(t *testing.T) {
	s := NewMemoryIntentSessionStore()
	_ = s.WithSession("s", func(tx SessionTx) error {
		_ = tx.Append(map[string]any{"id": "e1", "status": "pending"})
		_ = tx.Append(map[string]any{"id": "e2", "status": "pending"})
		if ok, err := tx.SetStatus("e2", "committed"); !ok || err != nil {
			t.Errorf("set e2: %v %v", ok, err)
		}
		return nil
	})
	ev := s.Snapshot("s")
	if len(ev) != 2 {
		t.Fatalf("%v", ev)
	}
	if ev[0]["status"] != "pending" || ev[1]["status"] != "committed" {
		t.Fatalf("only e2 changes: %v", ev)
	}
}
