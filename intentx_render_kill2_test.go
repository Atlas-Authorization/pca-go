package pca

import "testing"

func TestN2zRenderQuestionWithoutDimsHasNoTail(t *testing.T) {
	got := ixRenderQuestion(map[string]any{"verb": "zz.none"}, nil, map[string]any{})
	if got != `Should the agent be allowed to: perform "zz.none"?` {
		t.Fatalf("got %q", got)
	}
}

func TestN2zRenderConditionRefMustBeAString(t *testing.T) {
	defer func() {
		r := recover()
		if _, ok := r.(ixThrow); !ok {
			t.Fatalf("want an ixThrow refusal, got %v", r)
		}
	}()
	ixRenderCondition(map[string]any{"field": "a.b", "op": "eq", "ref": 5.0})
	t.Fatal("a non-string ref must be refused")
}

func TestN2zLowerFirstEmptyAndNewline(t *testing.T) {
	if got := ixLowerFirst(""); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := ixLowerFirst("\nAbc"); got != "\nAbc" {
		t.Fatalf("got %q", got)
	}
	if got := ixLowerFirst("Abc"); got != "abc" {
		t.Fatalf("got %q", got)
	}
}

func TestN2zDiffClaimsReportsShapeDifference(t *testing.T) {
	mk := func(box bool) []any {
		return []any{map[string]any{"verb": "v", "allowed": true, "boxShaped": box, "dims": []any{}}}
	}
	for _, c := range [][2]bool{{true, false}, {false, true}} {
		out := ixDiffClaims(mk(c[0]), mk(c[1]), ixKillWords())
		if len(out) != 1 {
			t.Fatalf("want one difference, got %v", out)
		}
		m := out[0].(map[string]any)
		if m["kind"] != "shape" || m["text"] != "shape v" {
			t.Fatalf("got %v", m)
		}
	}
	if out := ixDiffClaims(mk(true), mk(true), ixKillWords()); len(out) != 0 {
		t.Fatalf("same shape must not differ: %v", out)
	}
	if out := ixDiffClaims(mk(false), mk(false), ixKillWords()); len(out) != 0 {
		t.Fatalf("same shape must not differ: %v", out)
	}
}
