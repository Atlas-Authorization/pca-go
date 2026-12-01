package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestKillActionJSONLToDefsNamesTheLine(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"notjson", "line 1: not JSON"},
		{"\nnotjson", "line 2: not JSON"},
		{"\n\nnotjson", "line 3: not JSON"},
	} {
		_, err := ActionJSONLToDefs(c.text)
		var ce *CodedError
		if !errors.As(err, &ce) || ce.Code != "bad_defs" || ce.Msg != c.want {
			t.Fatalf("%q: %v", c.text, err)
		}
	}
	for _, c := range []struct{ text, prefix string }{{"{}", "line 1: "}, {"\n{}", "line 2: "}} {
		_, err := ActionJSONLToDefs(c.text)
		var ce *CodedError
		if !errors.As(err, &ce) || ce.Code != "bad_defs" || !strings.HasPrefix(ce.Msg, c.prefix) || strings.HasSuffix(ce.Msg, "not JSON") {
			t.Fatalf("%q: %v", c.text, err)
		}
	}
}

func TestKillActionDefsToJSONLRefusesANonCanonicalDef(t *testing.T) {
	out, err := ActionDefsToJSONL([]map[string]any{{"verb": "\xed\xa0\x80"}})
	if err == nil || out != "" {
		t.Fatalf("a def that cannot be canonicalized must error: %q %v", out, err)
	}
}
