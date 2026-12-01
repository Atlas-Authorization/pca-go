package pca

import "testing"

func TestN2xFreezeAgentEqualStringKeysKeepInsertionOrder(t *testing.T) {
	// the number 1 and the string "1" sort equal; the stable sort must keep the existing element first
	s, err := FreezeAgent(map[string]any{"frozen": []any{float64(1)}}, "1")
	if err != nil {
		t.Fatal(err)
	}
	f := s["frozen"].([]any)
	if len(f) != 2 || f[0] != float64(1) || f[1] != "1" {
		t.Fatalf("stable order lost: %#v", f)
	}
}
