package pca

import "testing"

// A backslash followed by the last character of the text keeps both (the pair is not dropped).
func TestK9xYdSlashEscapesKeepsTheLastEscapedCharacter(t *testing.T) {
	for _, in := range []string{"\"a\\q", "\"a\\\""} {
		if got := ydSlashEscapes(in); got != in {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestK9xYamlJSONBraces(t *testing.T) {
	n, err := yamlParseJSON("{ }")
	if err != nil || n.kind != "map" || len(n.items) != 0 {
		t.Fatalf("{ }: %v %v", n, err)
	}
	for _, in := range []string{"{", "{ "} {
		if _, err := yamlParseJSON(in); err == nil {
			t.Errorf("%q: a truncated object must be refused", in)
		}
	}
}

// Only an object entry of actions has parameter positions; a list entry that happens to hold the word params has none.
func TestK9xYamlPositionsIgnoreNonObjectEntries(t *testing.T) {
	root, err := yamlParseDocument("actions:\n  - [params, {a: 1}]\n", true)
	if err != nil {
		t.Fatal(err)
	}
	pos := yamlPositionsOf(root)
	if len(pos) != 1 || len(pos[0].params) != 0 {
		t.Fatalf("got %+v", pos)
	}
}
