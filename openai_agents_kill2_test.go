package pca

import (
	"encoding/json"
	"testing"
)

func TestN5xOaIsRecord(t *testing.T) {
	for _, v := range []any{nil, "x", "", true, 1.5, 3, int64(4), json.Number("7")} {
		if oaIsRecord(v) {
			t.Errorf("%#v is not a record", v)
		}
	}
	for _, v := range []any{map[string]any{}, map[string]any{"a": 1.0}} {
		if !oaIsRecord(v) {
			t.Errorf("%#v is a record", v)
		}
	}
}

func TestN5xOaMergeOptionsMode(t *testing.T) {
	base := OAToolOptions{Mode: "base-mode"}
	if out := oaMergeOptions(base, &OAToolOptions{Mode: "over-mode"}); out.Mode != "over-mode" {
		t.Errorf("a per-tool mode wins: %q", out.Mode)
	}
	if out := oaMergeOptions(base, &OAToolOptions{}); out.Mode != "base-mode" {
		t.Errorf("the shared mode is the fallback: %q", out.Mode)
	}
}
