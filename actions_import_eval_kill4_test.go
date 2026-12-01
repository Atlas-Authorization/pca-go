package pca

import "testing"

func TestK7xEvalFirstWord(t *testing.T) {
	for in, want := range map[string]string{"GetThing": "get", "list_all": "list", "123": "123", "_X": "_x"} {
		if got := aevFirstWord(in); got != want {
			t.Fatalf("aevFirstWord(%q) = %q want %q", in, got, want)
		}
	}
}

func TestK7xEvalOpenAPIDocOperationIDOnlyWithName(t *testing.T) {
	doc := aevOpenAPIDoc([]map[string]any{{"kind": "openapi", "name": "", "path": "/n", "method": "get", "params": []any{}}})
	op := doc["paths"].(map[string]any)["/n"].(map[string]any)["get"].(map[string]any)
	if _, has := op["operationId"]; has {
		t.Fatalf("an empty name sets no operation id: %v", op)
	}
	doc = aevOpenAPIDoc([]map[string]any{{"kind": "openapi", "name": "n", "path": "/n", "method": "get", "params": []any{}}})
	op = doc["paths"].(map[string]any)["/n"].(map[string]any)["get"].(map[string]any)
	if op["operationId"] != "n" {
		t.Fatalf("a name is the operation id: %v", op)
	}
}

func TestK7xEvalPctNegative(t *testing.T) {
	for in, want := range map[float64]string{-0.5: "-50.0%", -0.25: "-25.0%", 0.5: "50.0%", 0: "0.0%"} {
		if got := aevPct(jsNumber(in)); got != want {
			t.Fatalf("aevPct(%v) = %q want %q", in, got, want)
		}
	}
}
