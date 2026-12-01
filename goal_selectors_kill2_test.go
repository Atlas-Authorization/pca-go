package pca

import (
	"errors"
	"strings"
	"testing"
)

func n2zSelFullGoal(cat map[string]any) map[string]any {
	sg := l2cSelGoal(cat)
	sg["principal"], sg["ontDigest"], sg["nlDigest"] = "p", "o", "n"
	sg["sources"], sg["escalateOn"] = []any{}, []any{}
	sg["validity"] = map[string]any{"notBefore": 0.0, "notAfter": 1.0, "maxIdle": 0.0}
	sg["deleg"] = map[string]any{"mayTouch": []any{}, "maxDepth": 1.0, "narrowOnly": true}
	return sg
}

func TestN2zSelCatalogKeepsRoleInsertionOrder(t *testing.T) {
	d := l2cDef(map[string]any{"a": map[string]any{"type": "string", "max_len": 8.0, "role": "zeta"}, "b": map[string]any{"type": "string", "max_len": 8.0, "role": "alpha"}})
	c := goalSelCatalogOfDefs([]any{d}, nil, nil)
	roles := c["verbs"].([]any)[0].(map[string]any)["roles"].(map[string]any)
	keys := jsKeys(roles)
	if len(keys) != 2 || keys[0] != "zeta" || keys[1] != "alpha" {
		t.Fatalf("roles keep the order they first appear in: %v", keys)
	}
}

func TestN2zSelCodedErrorWithAOneCharacterCode(t *testing.T) {
	var ce *CodedError
	if !errors.As(goalSelectorsCoded(errors.New("a: b")), &ce) || ce.Code != "a" {
		t.Fatalf("got %v", ce)
	}
	plain := errors.New(": b")
	if got := goalSelectorsCoded(plain); got != plain {
		t.Fatalf("an empty code is not a code: %v", got)
	}
}

// A role that is not a string never reads a role entry of the empty name.
func TestN2zSelResolveRoleNonStringRole(t *testing.T) {
	cat := l2cSelCat()
	cat["verbs"].([]any)[0].(map[string]any)["roles"] = map[string]any{"": []any{"to"}}
	if r := goalResolveRole(l2cSelOnt(), cat, "v1", 5.0); r != nil {
		t.Fatalf("got %v", r)
	}
}

func TestN2zSelReasonsStopAtFirstBadGrantAndBound(t *testing.T) {
	cat := l2cSelCat()
	sg := l2cSelGoal(cat)
	bad := func(id string) any {
		return map[string]any{"gid": id, "sel": map[string]any{"k": "trait", "all_of": []any{"unknown.t"}, "none_of": []any{}}, "cond": map[string]any{"k": "true"}}
	}
	sg["grants"] = []any{bad("g1"), bad("g2")}
	n := 0
	for _, r := range goalSelReasons(sg, l2cSelOnt(), cat) {
		if r == "bad_grant_selector" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("bad_grant_selector x%d", n)
	}
}

func TestN2zSelTraitClosureRefusesANonStringTrait(t *testing.T) {
	_, err := anlTry(func() any { return goalTraitClosure([]any{true}, nil) })
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "unknown_trait" || ce.Msg != "unknown_trait: unknown trait true" {
		t.Fatalf("got %v", err)
	}
}

func TestN2zSelStrRefusesANonString(t *testing.T) {
	if m := l2cThrows(func() any { return goalSelectorsStr(5.0) }); m != "must be str, not "+anlJS(5.0) {
		t.Fatalf("got %q", m)
	}
	if got := goalSelectorsStr("ok"); got != "ok" {
		t.Fatalf("got %q", got)
	}
}

func TestN2zSelEncodeCatalogRefusesNonObjectRoles(t *testing.T) {
	c := map[string]any{"known": []any{}, "verbs": []any{map[string]any{"verb": "v", "traits": []any{}, "roles": "x"}}}
	if m := l2cThrows(func() any { return goalEncodeSelCatalog(c) }); m != "roles is not an object" {
		t.Fatalf("got %q", m)
	}
}

// The exported wrappers return the value of the function they wrap, or its failure with a zero value.
func TestN2zSelExportedWrappers(t *testing.T) {
	cat := l2cSelCat()
	sg := n2zSelFullGoal(cat)
	ont := l2cSelOnt()

	if s, err := GoalSelCatalogDigest(cat); err != nil || s == "" || s != goalSelCatalogDigest(cat) {
		t.Fatalf("catalog digest: %q %v", s, err)
	}
	if s, err := GoalSelCatalogDigest(killLoneSurrogate); err == nil || s != "" {
		t.Fatalf("catalog digest of an unhashable value: %q %v", s, err)
	}
	if s, err := GoalSelGoalDigest(sg); err != nil || s == "" || s != goalSelGoalDigest(sg) {
		t.Fatalf("goal digest: %q %v", s, err)
	}
	if s, err := GoalSelGoalDigest(killLoneSurrogate); err == nil || s != "" {
		t.Fatalf("goal digest of an unhashable value: %q %v", s, err)
	}

	bounds := n2zSelFullGoal(cat)
	bounds["bounds"] = []any{map[string]any{"bid": "b1", "sel": map[string]any{"k": "x", "all_of": []any{}, "none_of": []any{}}, "value": map[string]any{"k": "lit", "v": 1.0}}}
	if r, err := GoalExpandSelGoal(sg, ont, cat); err != nil || r == nil || r["goal"] == nil {
		t.Fatalf("expand: %v %v", r, err)
	}
	if r, err := GoalExpandSelGoal(bounds, ont, cat); err == nil || r != nil {
		t.Fatalf("expand of a bad bound: %v %v", r, err)
	}

	if r, err := GoalSelReasons(sg, ont, cat); err != nil || r == nil || len(r) != 0 {
		t.Fatalf("reasons: %v %v", r, err)
	}
	if r, err := GoalSelReasons(map[string]any{}, ont, cat); err == nil || r != nil {
		t.Fatalf("reasons of a malformed goal: %v %v", r, err)
	}

	okc := func(any, any) map[string]any { return map[string]any{"ok": true, "policy": "P"} }
	if r, err := GoalCompileSelGoal(sg, ont, cat, okc); err != nil || r == nil || r["policy"] != "P" {
		t.Fatalf("compile: %v %v", r, err)
	}
	if r, err := GoalCompileSelGoal(sg, ont, cat, nil); err == nil || r != nil || !strings.Contains(err.Error(), "needs a core compiler") {
		t.Fatalf("compile without a compiler: %v %v", r, err)
	}

	if r, err := GoalRenderSelCard(sg, ont, cat, nil); err != nil || r == nil || len(r["lines"].([]any)) == 0 {
		t.Fatalf("card: %v %v", r, err)
	}
	if r, err := GoalRenderSelCard(bounds, ont, cat, nil); err == nil || r != nil {
		t.Fatalf("card of a bad bound: %v %v", r, err)
	}

	act := map[string]any{"verb": "v1", "params": map[string]any{"to": "x"}}
	if r, err := GoalWithRoleParams(act, cat); err != nil || r == nil || r["params"].(map[string]any)["@recipient"] != "x" {
		t.Fatalf("role params: %v %v", r, err)
	}
	if r, err := GoalWithRoleParams(map[string]any{"verb": "v1", "params": "s"}, cat); err == nil || r != nil {
		t.Fatalf("role params of a bad act: %v %v", r, err)
	}

	if r, err := GoalSelCarrier(sg); err != nil || r == nil || r["v"] == nil {
		t.Fatalf("carrier: %v %v", r, err)
	}
	if r, err := GoalSelCarrier(map[string]any{}); err == nil || r != nil {
		t.Fatalf("carrier of a malformed goal: %v %v", r, err)
	}

	if r, err := GoalEncodeSelCatalog(cat); err != nil || len(r) == 0 {
		t.Fatalf("encode: %v %v", r, err)
	}
	bad := map[string]any{"known": []any{}, "verbs": []any{map[string]any{"verb": "v", "traits": []any{}, "roles": "x"}}}
	if r, err := GoalEncodeSelCatalog(bad); err == nil || r != nil {
		t.Fatalf("encode of a bad catalog: %v %v", r, err)
	}
}
