package pca

import (
	"errors"
	"strings"
	"testing"
)

func l2cThrows(f func() any) string {
	_, err := anlTry(f)
	if err == nil {
		return ""
	}
	return err.Error()
}

func l2cSelOnt() map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "v1", "cls": "read", "params": []any{map[string]any{"path": "to", "ty": "str"}}}}}
}

func l2cSelCat() map[string]any {
	return map[string]any{"known": []any{"t.a"}, "verbs": []any{map[string]any{"verb": "v1", "traits": []any{"t.a"}, "roles": map[string]any{"recipient": []any{"to"}}}}}
}

func l2cSelGoal(cat map[string]any) map[string]any {
	return map[string]any{"catDigest": goalSelCatalogDigest(cat), "grants": []any{}, "prohibits": []any{}, "bounds": []any{},
		"deleg": map[string]any{"mayTouch": []any{}}, "wildcardAck": []any{}, "holes": []any{}}
}

func l2cDef(params map[string]any) map[string]any {
	return map[string]any{"verb": "x.one", "resource": map[string]any{"type": "rt", "id": "*", "scope": "one"}, "params": params}
}

func TestL2cSelCatalogOfDefsFailures(t *testing.T) {
	if m := l2cThrows(func() any { return goalSelCatalogOfDefs([]any{"x"}, nil, nil) }); m != "def is not an object" {
		t.Errorf("non-object def: %q", m)
	}
	if m := l2cThrows(func() any { return goalSelCatalogOfDefs([]any{map[string]any{"verb": "x.one"}}, nil, nil) }); m != "def.params is not an object" {
		t.Errorf("missing params: %q", m)
	}
	bad := l2cDef(map[string]any{"p": map[string]any{"type": "string", "max_len": 8.0, "role": 5.0}})
	if m := l2cThrows(func() any { return goalSelCatalogOfDefs([]any{bad}, nil, nil) }); m != "role is not a string" {
		t.Errorf("non-string role: %q", m)
	}
	unk := l2cDef(map[string]any{})
	unk["traits"] = []any{"no.such.trait"}
	_, err := anlTry(func() any { return goalSelCatalogOfDefs([]any{unk}, nil, nil) })
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "unknown_trait" {
		t.Errorf("unknown trait: %v", err)
	}
}

func TestL2cSelCatalogOfDefsRolesAndRegistry(t *testing.T) {
	d := l2cDef(map[string]any{"a": map[string]any{"type": "string", "max_len": 8.0, "role": "r"}, "b": map[string]any{"type": "string", "max_len": 8.0, "role": "r"}})
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["x.extra"] = TraitDef{ID: "x.extra"}
	c := goalSelCatalogOfDefs([]any{d}, reg, nil)
	verbs := c["verbs"].([]any)
	roles := verbs[0].(map[string]any)["roles"].(map[string]any)
	got, _ := roles["r"].([]any)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("roles = %v", roles)
	}
	found := false
	for _, k := range c["known"].([]any) {
		found = found || k == "x.extra"
	}
	if !found {
		t.Error("the supplied registry was replaced by the core one")
	}
}

func TestL2cSelCodedErrorKeepsPlainErrors(t *testing.T) {
	plain := errors.New("plain failure")
	if got := goalSelectorsCoded(plain); got != plain {
		t.Errorf("got %v", got)
	}
	var ce *CodedError
	if !errors.As(goalSelectorsCoded(errors.New("unknown_trait: x")), &ce) || ce.Code != "unknown_trait" {
		t.Error("a coded error lost its code")
	}
}

func TestL2cSelCatalogOfUnknownDomain(t *testing.T) {
	if m := l2cThrows(func() any { return goalSelCatalogOfDomain("no-such-domain") }); !strings.Contains(m, "unknown domain") {
		t.Errorf("got %q", m)
	}
}

func TestL2cSelResolveRoleBadPaths(t *testing.T) {
	cat := l2cSelCat()
	cat["verbs"].([]any)[0].(map[string]any)["roles"] = map[string]any{"recipient": "to"}
	if m := l2cThrows(func() any { return goalResolveRole(l2cSelOnt(), cat, "v1", "recipient") }); m != "role paths is not an array" {
		t.Errorf("got %q", m)
	}
	if r := goalResolveRole(l2cSelOnt(), l2cSelCat(), "v1", "recipient"); r == nil || r["path"] != "to" {
		t.Errorf("a unique role did not resolve: %v", r)
	}
}

func TestL2cSelNotConditionWithUnresolvedRole(t *testing.T) {
	cmp := func(role string) map[string]any {
		return map[string]any{"k": "cmp", "op": "eq", "l": map[string]any{"k": "role", "role": role}, "r": map[string]any{"k": "lit", "v": 1.0}}
	}
	if r := goalSelectorsResolveCond(l2cSelOnt(), l2cSelCat(), "v1", map[string]any{"k": "not", "c": cmp("zz")}); r != nil {
		t.Errorf("an unresolved role under not resolved: %v", r)
	}
	r, _ := goalSelectorsResolveCond(l2cSelOnt(), l2cSelCat(), "v1", map[string]any{"k": "not", "c": cmp("recipient")}).(map[string]any)
	if r == nil || r["k"] != "not" || r["c"] == nil {
		t.Errorf("a resolved role under not: %v", r)
	}
}

func TestL2cSelBoundWithUnknownSelectorKind(t *testing.T) {
	sg := l2cSelGoal(l2cSelCat())
	sg["bounds"] = []any{map[string]any{"bid": "b1", "sel": map[string]any{"k": "x", "all_of": []any{}, "none_of": []any{}}, "value": map[string]any{"k": "lit", "v": 1.0}}}
	if m := l2cThrows(func() any { return goalExpandSelGoal(sg, l2cSelOnt(), l2cSelCat()) }); m != "object of type NoneType has no len()" {
		t.Errorf("got %q", m)
	}
}

func TestL2cSelLen(t *testing.T) {
	if m := l2cThrows(func() any { goalSelectorsLen(nil); return nil }); m != "cannot read properties of null (reading 'length')" {
		t.Errorf("nil: %q", m)
	}
	if m := l2cThrows(func() any { goalSelectorsLen(anlUndef); return nil }); m != "cannot read properties of undefined (reading 'length')" {
		t.Errorf("undefined: %q", m)
	}
	if n, ok := goalSelectorsLen(5.0); n != 0 || ok {
		t.Errorf("number: %d %v", n, ok)
	}
	if n, ok := goalSelectorsLen("ab"); n != 2 || !ok {
		t.Errorf("string: %d %v", n, ok)
	}
	if n, ok := goalSelectorsLen([]any{1.0, 2.0, 3.0}); n != 3 || !ok {
		t.Errorf("list: %d %v", n, ok)
	}
}

func TestL2cSelReasonsStopAtFirstOfEach(t *testing.T) {
	cat := map[string]any{"known": []any{}, "verbs": []any{
		map[string]any{"verb": "zz1", "traits": []any{}, "roles": map[string]any{}},
		map[string]any{"verb": "zz2", "traits": []any{}, "roles": map[string]any{}}}}
	sg := l2cSelGoal(cat)
	bad := func(id string) any {
		return map[string]any{"pid": id, "target": map[string]any{"k": "trait", "all_of": []any{"unknown.t"}, "none_of": []any{}}, "cond": map[string]any{"k": "true"}}
	}
	sg["prohibits"] = []any{bad("p1"), bad("p2")}
	count := func(rs []any, want string) int {
		n := 0
		for _, r := range rs {
			if r == want {
				n++
			}
		}
		return n
	}
	rs := goalSelReasons(sg, l2cSelOnt(), cat)
	if count(rs, "catalog_mismatch") != 1 {
		t.Errorf("catalog_mismatch x%d in %v", count(rs, "catalog_mismatch"), rs)
	}
	if count(rs, "bad_prohibit_selector") != 1 {
		t.Errorf("bad_prohibit_selector x%d in %v", count(rs, "bad_prohibit_selector"), rs)
	}
	good := goalSelReasons(l2cSelGoal(l2cSelCat()), l2cSelOnt(), l2cSelCat())
	if len(good) != 0 {
		t.Errorf("a well typed goal has reasons %v", good)
	}
}

func TestL2cSelCompileSelGoal(t *testing.T) {
	cat := l2cSelCat()
	sg := l2cSelGoal(cat)
	if m := l2cThrows(func() any { return goalCompileSelGoal(sg, l2cSelOnt(), cat, nil) }); !strings.Contains(m, "needs a core compiler") {
		t.Errorf("nil compiler: %q", m)
	}
	okc := func(any, any) map[string]any { return map[string]any{"ok": true, "policy": "P"} }
	r := goalCompileSelGoal(sg, l2cSelOnt(), cat, okc)
	if r["ok"] != true || r["policy"] != "P" || r["goal"] == nil || r["report"] == nil {
		t.Errorf("ok result: %v", r)
	}
	badc := func(any, any) map[string]any { return map[string]any{"ok": false, "reasons": []any{"r1"}} }
	r = goalCompileSelGoal(sg, l2cSelOnt(), cat, badc)
	if r["ok"] != false || len(r["reasons"].([]any)) != 1 {
		t.Errorf("refused result: %v", r)
	}
	if _, has := r["policy"]; has {
		t.Error("a refused compile carries a policy")
	}
}

func TestL2cSelWithRoleParams(t *testing.T) {
	cat := l2cSelCat()
	if m := l2cThrows(func() any { return goalWithRoleParams(map[string]any{"verb": "v1", "params": "s"}, cat) }); m != "params is not an object" {
		t.Errorf("params: %q", m)
	}
	badRoles := l2cSelCat()
	badRoles["verbs"].([]any)[0].(map[string]any)["roles"] = "x"
	if m := l2cThrows(func() any { return goalWithRoleParams(map[string]any{"verb": "v1", "params": map[string]any{}}, badRoles) }); m != "roles is not an object" {
		t.Errorf("roles: %q", m)
	}
	badPaths := l2cSelCat()
	badPaths["verbs"].([]any)[0].(map[string]any)["roles"] = map[string]any{"r": "x"}
	if m := l2cThrows(func() any { return goalWithRoleParams(map[string]any{"verb": "v1", "params": map[string]any{}}, badPaths) }); m != "role paths is not an array" {
		t.Errorf("paths: %q", m)
	}
	two := l2cSelCat()
	two["verbs"].([]any)[0].(map[string]any)["roles"] = map[string]any{"r": []any{"a", "b"}, "s": []any{"a"}}
	out := goalWithRoleParams(map[string]any{"verb": "v1", "params": map[string]any{"a": 1.0, "b": 2.0, "@forged": 9.0}}, two)
	p := out["params"].(map[string]any)
	if _, has := p["@r"]; has {
		t.Error("a role on two parameters was resolved")
	}
	if p["@s"] != 1.0 {
		t.Errorf("a role on one parameter: %v", p)
	}
	if _, has := p["@forged"]; has {
		t.Error("a caller-supplied role key survived")
	}
}

func TestL2cSelTraitClosureWithRegistry(t *testing.T) {
	reg := Registry{"x.t": TraitDef{ID: "x.t", Implies: []string{"x.u"}}, "x.u": TraitDef{ID: "x.u"}}
	got := goalTraitClosure([]any{"x.t"}, reg)
	if len(got) != 2 || got[0] != "x.t" || got[1] != "x.u" {
		t.Errorf("got %v", got)
	}
}
