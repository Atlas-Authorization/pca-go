package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestN7xDefsToJSONLKeepsTheOrderOfEqualVerbs(t *testing.T) {
	out, err := ActionDefsToJSONL([]map[string]any{{"verb": "a.b.c", "n": jnum(1)}, {"verb": "a.b.c", "n": jnum(2)}})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"n":1`) || !strings.Contains(lines[1], `"n":2`) {
		t.Fatalf("equal verbs must keep their input order: %q", out)
	}
}

func TestN7xImporterRefusals(t *testing.T) {
	doc := map[string]any{"type": "object"}
	_, _, err := ActionImporters["jsonschema"](doc, map[string]any{"ns": "api"})
	if err == nil || err.Error() != "a JSON Schema import needs --verb <ns.noun.action>" {
		t.Fatalf("no verb: %v", err)
	}
	defs, todo, err := ActionImporters["jsonschema"](doc, map[string]any{"ns": "api", "verb": "nope"})
	var ce *CodedError
	if defs != nil || todo != nil || !errors.As(err, &ce) || ce.Code != "bad_verb" {
		t.Fatalf("a bad verb is the importer's error: %v %v %v", defs, todo, err)
	}
}
