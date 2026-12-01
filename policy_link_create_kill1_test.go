package pca

import "testing"

func n7xLinkDef(literal string) map[string]any {
	return g05Tpl(map[string]any{"a": g05Str()}, g05Where(map[string]any{"$slot": "a"}), g05Where(literal))
}

func TestN7xCreateLinkFailsWhenTheDefinitionHasNoCanonicalForm(t *testing.T) {
	// a lone surrogate has no canonical form: the digest of the definition cannot be taken
	ref, err := CreateLink(n7xLinkDef("\xed\xa0\x80"), map[string]any{"a": "x"}, false)
	if err == nil || ref != nil {
		t.Fatalf("%v %v", ref, err)
	}
	if ref, err := CreateLink(n7xLinkDef("ok"), map[string]any{"a": "x"}, false); err != nil || ref == nil {
		t.Fatalf("a canonical definition must link: %v", err)
	}
}

func TestN7xCreateLinkFailsWhenTheSlotsHaveNoCanonicalForm(t *testing.T) {
	ref, err := CreateLink(n7xLinkDef("ok"), map[string]any{"a": "\xed\xa0\x80"}, true)
	if err == nil || ref != nil {
		t.Fatalf("%v %v", ref, err)
	}
}
