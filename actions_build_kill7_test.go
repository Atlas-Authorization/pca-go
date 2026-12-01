package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP5xBuildAtTheInlineLimitJudgesTheDefsNotTheSize(t *testing.T) {
	defs := make([]any, maxInlinePackDefs)
	for i := range defs {
		defs[i] = l4Def()
	}
	_, err := ActionBuildArtifacts(defs, map[string]any{}, coreRegistry, nil)
	if err == nil || err.Error() != "verb 'a.b' appears twice" {
		t.Fatalf("exactly 4096 defs are not over the limit: %v", err)
	}
	_, err = ActionBuildArtifacts(append(defs, l4Def()), map[string]any{}, coreRegistry, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "a pack above 4096 defs must be sharded") {
		t.Fatalf("4097 defs: %v", err)
	}
}

func TestP5xBuildReportsADefDigestFailure(t *testing.T) {
	a, b := l4Def(), l4Def()
	a["title"] = math.NaN()
	b["title"] = math.NaN()
	b["verb"] = "a.c"
	_, want := defDigest(a)
	if want == nil {
		t.Fatal("a NaN title must make defDigest fail")
	}
	_, err := ActionBuildArtifacts([]any{a, b}, map[string]any{}, coreRegistry, nil)
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestP5xSignPackRefusesABadSeed(t *testing.T) {
	pack := l4Pack(t)
	if out, err := ActionSignPack(pack, "k1", []byte{1, 2, 3}, coreRegistry); err == nil || out != nil {
		t.Fatalf("a short seed must be refused: %v %v", out, err)
	}
}

func TestP5xPackConsistencyNamesAMalformedDefAsQuestionMark(t *testing.T) {
	for _, x := range []any{map[string]any{"verb": nil}, "not a map"} {
		e := validateDef(x)
		if e == "" {
			t.Fatalf("setup: %v must be an invalid def", x)
		}
		got := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": []any{x}}, coreRegistry)
		if got != "def ?: "+e {
			t.Fatalf("got %q want %q", got, "def ?: "+e)
		}
	}
	got := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": []any{map[string]any{"verb": "x.y"}}}, coreRegistry)
	if !strings.HasPrefix(got, "def x.y: ") {
		t.Fatalf("a named verb is shown: %q", got)
	}
}

func TestP5xTypesPascalAndSetUnion(t *testing.T) {
	if got := typesPascal("a..b_c"); got != "ABC" {
		t.Fatalf("%q", got)
	}
	if got := typesTs(map[string]any{"type": "set", "values": []any{"a"}}); got != `Array<"a">` {
		t.Fatalf("one value: %q", got)
	}
	if got := typesTs(map[string]any{"type": "set", "values": []any{"a", "b"}}); got != `Array<"a" | "b">` {
		t.Fatalf("two values: %q", got)
	}
	if got := typesTs(map[string]any{"type": "set"}); got != "Array<string>" {
		t.Fatalf("no values: %q", got)
	}
}
