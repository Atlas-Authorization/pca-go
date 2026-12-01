package pca

import "testing"

func n4xIxPanicMsg(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(ixThrow); ok {
				msg = e.msg
			} else {
				msg = "other panic"
			}
		}
	}()
	f()
	return ""
}

// A categorical cell index equal to the number of values is refused with the reference's message.
func TestN4xCellCoordsIndexPastEnd(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"path": "x", "kind": "cat", "values": []any{map[string]any{"value": "a"}}}}}
	if got := n4xIxPanicMsg(func() { ixCellCoords(vs, []any{float64(1)}) }); got != "cell index out of range" {
		t.Fatalf("got %q", got)
	}
	if out := ixCellCoords(vs, []any{float64(0)}); out["x"] == nil {
		t.Fatalf("index 0 must name the value: %v", out)
	}
}
