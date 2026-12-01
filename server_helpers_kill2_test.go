package pca

import "testing"

func TestP7xUndoAdmissionErrorNotAnObject(t *testing.T) {
	const want = "an admission must be an object"
	var nilPtr *UndoAdmission
	for _, v := range []any{nilPtr, 5, "x", nil, []any{}} {
		if got := UndoAdmissionError(v); got != want {
			t.Errorf("%v: %q", v, got)
		}
	}
	m := map[string]any{"id": "a", "window_end": 3.0, "compensation": map[string]any{"verb": "undo"}}
	if got := UndoAdmissionError(m); got != "" {
		t.Errorf("a decoded admission: %q", got)
	}
}

func TestP7xPcaStateKeyAudienceScopeWithoutAudience(t *testing.T) {
	if got := PcaStateKey("g", "h", "audience-grant-holder", nil); got != "aud::g:h" {
		t.Errorf("%q", got)
	}
	aud := "a b"
	if got := PcaStateKey("g", "h", "", &aud); got != "aud:a%20b:g:h" {
		t.Errorf("%q", got)
	}
	if got := PcaStateKey("g", "h", "", nil); got != "g:h" {
		t.Errorf("%q", got)
	}
}
