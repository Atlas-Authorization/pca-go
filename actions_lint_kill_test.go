package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func l7yDef(verb string, params map[string]any, extra map[string]any) map[string]any {
	d := map[string]any{"v": jsNumber(1), "kind": "pca-action-def", "verb": verb, "title": "Do it", "effects": []any{"update"},
		"resource": map[string]any{"type": "rt", "id": "*", "scope": "set"}, "params": params,
		"review": map[string]any{"state": "unreviewed"}}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func l7yLint(t *testing.T, opts map[string]any, defs ...map[string]any) []map[string]any {
	t.Helper()
	raw := make([]any, len(defs))
	for i, d := range defs {
		raw[i] = d
	}
	out, err := ActionLintDefs(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	fs := make([]map[string]any, len(out))
	for i, f := range out {
		fs[i] = f.(map[string]any)
	}
	return fs
}

func l7yFind(fs []map[string]any, rule, sub string) bool {
	for _, f := range fs {
		if f["rule"] == rule && strings.Contains(f["message"].(string), sub) {
			return true
		}
	}
	return false
}

func l7yWant(t *testing.T, label string, fs []map[string]any, rule, sub string, want bool) {
	t.Helper()
	if got := l7yFind(fs, rule, sub); got != want {
		t.Fatalf("%s: %s %q present=%v want %v (%v)", label, rule, sub, got, want, fs)
	}
}

func l7yStrs(t *testing.T, label string, got []string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(append([]string(nil), got...), append([]string(nil), want...)) {
		t.Fatalf("%s: got %v want %v", label, got, want)
	}
}

func TestL7yBindingKeysAsyncapi(t *testing.T) {
	got := lintBindingKeys(map[string]any{"bindings": map[string]any{"asyncapi": map[string]any{"op": "send", "channel": "c"}}})
	l7yStrs(t, "asyncapi", got, "asyncapi:send c")
}

func TestL7yVocabularySkipsNonObjectParam(t *testing.T) {
	m := map[string]any{"params": map[string]any{"a": "x", "b": map[string]any{"role": "BAD ROLE"}}}
	l7yStrs(t, "vocab", lintVocabularyIssues(m, coreRegistry), "b: unknown role 'BAD ROLE'")
}

func l7yPrules(t *testing.T, scope string, id any, params map[string]any, rule string) []string {
	t.Helper()
	d := l7yDef("a.b", params, nil)
	d["resource"] = map[string]any{"type": "rt", "id": id, "scope": scope}
	return ActionPrulesViolations(d, []string{rule})
}

func TestL7yPrulesMoneyHasCurrency(t *testing.T) {
	amt := func(unit any) map[string]any {
		p := map[string]any{"type": "integer", "role": "money.amount", "min": jsNumber(0), "max": jsNumber(9)}
		if unit != nil {
			p["unit"] = unit
		}
		return p
	}
	cur := func(role, format string) map[string]any { return map[string]any{"type": "string", "role": role, "format": format} }
	const r = "money_has_currency"
	l7yStrs(t, "string ccy", l7yPrules(t, "set", "*", map[string]any{"a": amt(map[string]any{"kind": "money", "ccy": "USD"})}, r))
	l7yStrs(t, "no unit", l7yPrules(t, "set", "*", map[string]any{"a": amt(nil)}, r), r)
	l7yStrs(t, "non-money unit", l7yPrules(t, "set", "*", map[string]any{"a": amt(map[string]any{"kind": "duration", "ccy": "USD"})}, r), r)
	from := map[string]any{"kind": "money", "ccy": map[string]any{"from": "cur"}}
	l7yStrs(t, "from ok", l7yPrules(t, "set", "*", map[string]any{"a": amt(from), "cur": cur("money.currency", "iso_currency")}, r))
	l7yStrs(t, "from bad format", l7yPrules(t, "set", "*", map[string]any{"a": amt(from), "cur": cur("money.currency", "email")}, r), r)
	l7yStrs(t, "from bad role", l7yPrules(t, "set", "*", map[string]any{"a": amt(from), "cur": cur("text.message", "iso_currency")}, r), r)
	l7yStrs(t, "from missing", l7yPrules(t, "set", "*", map[string]any{"a": amt(from)}, r), r)
	// no ccy at all: the lookup name must stay "" and not fall back to the stringified null
	l7yStrs(t, "no ccy", l7yPrules(t, "set", "*", map[string]any{"a": amt(map[string]any{"kind": "money"}), "null": cur("money.currency", "iso_currency")}, r), r)
}

func TestL7yPrulesMoneyAmountBounded(t *testing.T) {
	const r = "money_amount_bounded"
	mk := func(typ string, min, max bool) map[string]any {
		p := map[string]any{"type": typ, "role": "money.amount"}
		if min {
			p["min"] = jsNumber(0)
		}
		if max {
			p["max"] = jsNumber(9)
		}
		return p
	}
	l7yStrs(t, "bounded", l7yPrules(t, "set", "*", map[string]any{"a": mk("integer", true, true)}, r))
	l7yStrs(t, "none", l7yPrules(t, "set", "*", map[string]any{"a": mk("integer", false, false)}, r), r)
	l7yStrs(t, "min only", l7yPrules(t, "set", "*", map[string]any{"a": mk("integer", true, false)}, r), r)
	l7yStrs(t, "max only", l7yPrules(t, "set", "*", map[string]any{"a": mk("integer", false, true)}, r), r)
	l7yStrs(t, "not integer", l7yPrules(t, "set", "*", map[string]any{"a": mk("string", true, true)}, r), r)
}

func TestL7yPrulesIDNotWildcard(t *testing.T) {
	const r = "id_not_wildcard"
	l7yStrs(t, "star one", l7yPrules(t, "one", "*", map[string]any{}, r), r)
	l7yStrs(t, "star set", l7yPrules(t, "set", "*", map[string]any{}, r))
	l7yStrs(t, "exact one", l7yPrules(t, "one", map[string]any{"exact": "x"}, map[string]any{}, r))
}

func TestL7yPrulesArrayBounded(t *testing.T) {
	const r = "array_bounded"
	l7yStrs(t, "unbounded", l7yPrules(t, "set", "*", map[string]any{"a": map[string]any{"type": "array"}}, r), r)
	l7yStrs(t, "bounded", l7yPrules(t, "set", "*", map[string]any{"a": map[string]any{"type": "array", "max_items": jsNumber(3)}}, r))
}

func TestL7yPrulesExportBounded(t *testing.T) {
	const r = "export_bounded"
	lim := func(withMax bool) map[string]any {
		p := map[string]any{"type": "integer", "role": "count.limit"}
		if withMax {
			p["max"] = jsNumber(10)
		}
		return p
	}
	l7yStrs(t, "one", l7yPrules(t, "one", "*", map[string]any{}, r))
	l7yStrs(t, "set no limit", l7yPrules(t, "set", "*", map[string]any{}, r), r)
	l7yStrs(t, "set limit no max", l7yPrules(t, "set", "*", map[string]any{"n": lim(false)}, r), r)
	l7yStrs(t, "set limit max", l7yPrules(t, "set", "*", map[string]any{"n": lim(true)}, r))
}

func TestL7yPrulesSecretNotLogged(t *testing.T) {
	const r = "secret_not_logged"
	l7yStrs(t, "untagged", l7yPrules(t, "set", "*", map[string]any{"k": map[string]any{"type": "string", "role": "credential.token"}}, r), r)
	l7yStrs(t, "tagged", l7yPrules(t, "set", "*", map[string]any{"k": map[string]any{"type": "string", "role": "credential.token", "tags": []any{"secret"}}}, r))
}

func TestL7yReversibilityForNumericKeys(t *testing.T) {
	mk := func(key string) map[string]any {
		return l7yDef("a.b", map[string]any{"k": map[string]any{"type": "integer", "min": jsNumber(0), "max": jsNumber(9)}},
			map[string]any{"reversibility": map[string]any{"by": "k", "map": map[string]any{key: "reversible"}, "default": "irreversible"}})
	}
	cases := []struct {
		label string
		key   string
		v     any
		want  string
	}{
		{"integer", "5", jsNumber(5), "reversible"},
		{"fraction", "1.5", jsNumber(1.5), "irreversible"},
		{"negative zero", "0", jsNumber(math.Copysign(0, -1)), "irreversible"},
		{"unsafe", jsLenientNumber(1e300), jsNumber(1e300), "irreversible"},
		{"not a scalar", "0", []any{}, "irreversible"},
	}
	for _, c := range cases {
		if got := ActionReversibilityFor(mk(c.key), map[string]any{"k": c.v}); got != c.want {
			t.Fatalf("%s: got %q want %q", c.label, got, c.want)
		}
	}
}

func TestL7yMayBeReversibleMap(t *testing.T) {
	mk := func(dflt string, m map[string]any) map[string]any {
		return map[string]any{"reversibility": map[string]any{"by": "k", "map": m, "default": dflt}}
	}
	if ActionMayBeReversible(mk("irreversible", map[string]any{"a": "irreversible"})) {
		t.Fatal("irreversible only")
	}
	if !ActionMayBeReversible(mk("irreversible", map[string]any{"a": "irreversible", "b": "reversible"})) {
		t.Fatal("a mapped reversible")
	}
	if !ActionMayBeReversible(mk("reversible", map[string]any{"a": "irreversible"})) {
		t.Fatal("default reversible")
	}
}

func TestL7yCompensationSkipsOptionalParam(t *testing.T) {
	s := map[string]any{"type": "string"}
	orig := l7yDef("a.b", map[string]any{"b": s}, nil)
	comp := l7yDef("a.c", map[string]any{"a": map[string]any{"type": "string", "required": false}, "b": s}, nil)
	got := ActionCompensationShape(orig, comp)
	shape, _ := got["shape"].(map[string]any)
	if got["ok"] != true || !reflect.DeepEqual(shape["copied"], []any{"b"}) {
		t.Fatalf("got %v", got)
	}
}

func TestL7ySortKeepsEqualFindingsStable(t *testing.T) {
	out, err := ActionLintDefs([]any{
		map[string]any{"effects": []any{"bogus"}},
		map[string]any{"verb": "", "effects": []any{"bogus"}},
	}, nil)
	if err != nil || len(out) != 2 {
		t.Fatalf("%v %v", out, err)
	}
	if _, has := out[0].(map[string]any)["verb"]; has {
		t.Fatal("equal findings were reordered")
	}
	if _, has := out[1].(map[string]any)["verb"]; !has {
		t.Fatal("equal findings were reordered")
	}
}

func TestL7yVocabularyIssueDoesNotStopTheLoop(t *testing.T) {
	fs, err := ActionLintDefs([]any{
		map[string]any{"verb": "a.b", "effects": []any{"b1"}},
		map[string]any{"verb": "a.c", "effects": []any{"b2"}},
	}, nil)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %v", fs, err)
	}
	l7yWant(t, "first", []map[string]any{fs[0].(map[string]any)}, "LD-007", "unknown effect 'b1'", true)
	l7yWant(t, "second", []map[string]any{fs[1].(map[string]any)}, "LD-007", "unknown effect 'b2'", true)
}

func TestL7yInvalidCustomTraitsReported(t *testing.T) {
	fs := l7yLint(t, map[string]any{"customTraits": []any{map[string]any{"id": "pca.destructive"}}})
	if len(fs) != 1 || fs[0]["rule"] != "LD-007" ||
		fs[0]["message"] != "invalid custom traits: custom trait 'pca.destructive' may not redefine a core trait" {
		t.Fatalf("got %v", fs)
	}
}

func l7yConfirmed(t *testing.T, signed bool) map[string]any {
	t.Helper()
	d := l7yDef("a.b", map[string]any{}, nil)
	dg, err := defDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	td, err := traitsDigest(coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	a := map[string]any{"def_digest": dg, "traits_digest": td, "facts_digest": "f", "reviewer_kid": "k", "ts": jsNumber(1),
		"final_traits": []any{}, "dismissed": []any{}}
	if signed {
		a["sig"] = "s"
	}
	d["review"] = map[string]any{"state": "confirmed", "attestation": a}
	return d
}

func TestL7yAttestationSignedByPinnedReviewer(t *testing.T) {
	const msg = "the attestation is not signed by a pinned reviewer"
	l7yWant(t, "no att, signed", l7yLint(t, nil, l7yConfirmed(t, true)), "LD-011", msg, false)
	l7yWant(t, "no att, unsigned", l7yLint(t, nil, l7yConfirmed(t, false)), "LD-011", msg, true)
	l7yWant(t, "att true, unsigned", l7yLint(t, map[string]any{"att": true}, l7yConfirmed(t, false)), "LD-011", msg, false)
	l7yWant(t, "att false, signed", l7yLint(t, map[string]any{"att": false}, l7yConfirmed(t, true)), "LD-011", msg, true)
	l7yWant(t, "att true, signed", l7yLint(t, map[string]any{"att": true}, l7yConfirmed(t, true)), "LD-011", msg, false)
}

func l7yReviewed(state string, reason string) map[string]any {
	d := l7yDef("a.b", map[string]any{}, map[string]any{"effects": []any{"read"}})
	d["review"] = map[string]any{"state": state,
		"attestation": map[string]any{"def_digest": "x", "traits_digest": "y", "facts_digest": "f", "reviewer_kid": "k", "ts": jsNumber(1),
			"final_traits": []any{}, "dismissed": []any{map[string]any{"trait": "pca.destructive", "reason": reason}}},
		"provenance": map[string]any{"union": []any{"pca.destructive"}}}
	return d
}

func TestL7yUnionDismissalCountsOnlyWhenConfirmed(t *testing.T) {
	const msg = "the union-added trait pca.destructive was removed without a signed dismissal"
	l7yWant(t, "unreviewed", l7yLint(t, nil, l7yReviewed("unreviewed", "long enough")), "LD-011", msg, true)
	l7yWant(t, "confirmed", l7yLint(t, nil, l7yReviewed("confirmed", "long enough")), "LD-011", msg, false)
}

func TestL7yDismissalReasonBoundary(t *testing.T) {
	const msg = "dismissed trait pca.destructive has no reason"
	l7yWant(t, "four", l7yLint(t, nil, l7yReviewed("unreviewed", "1234")), "LW-005", msg, true)
	l7yWant(t, "five", l7yLint(t, nil, l7yReviewed("unreviewed", "12345")), "LW-005", msg, false)
}

func TestL7yStablePackFlagsUnreviewedAndSuggested(t *testing.T) {
	mk := func(state string) map[string]any {
		d := l7yDef("a.b", map[string]any{}, nil)
		d["review"] = map[string]any{"state": state}
		return d
	}
	stable := map[string]any{"stability": "stable"}
	l7yWant(t, "unreviewed", l7yLint(t, stable, mk("unreviewed")), "LW-004", "a unreviewed def in a stable pack", true)
	l7yWant(t, "suggested", l7yLint(t, stable, mk("suggested")), "LW-004", "a suggested def in a stable pack", true)
	l7yWant(t, "authored", l7yLint(t, stable, mk("authored")), "LW-004", "in a stable pack", false)
	l7yWant(t, "confirmed", l7yLint(t, stable, mk("confirmed")), "LW-004", "in a stable pack", false)
	l7yWant(t, "beta", l7yLint(t, map[string]any{"stability": "beta"}, mk("unreviewed")), "LW-004", "in a stable pack", false)
}

func TestL7yMoneyMovingTraitNeedsIdempotency(t *testing.T) {
	const msg = "a money-moving action needs idempotency"
	d := l7yDef("a.b", map[string]any{}, map[string]any{"traits": []any{"pca.money_moving"}, "idempotency": map[string]any{"mode": "none"}})
	l7yWant(t, "trait only", l7yLint(t, nil, d), "LD-004", msg, true)
	p := l7yDef("a.b", map[string]any{}, map[string]any{"effects": []any{"pay"}, "idempotency": map[string]any{"mode": "none"}})
	l7yWant(t, "pay", l7yLint(t, nil, p), "LD-004", msg, true)
	n := l7yDef("a.b", map[string]any{}, map[string]any{"idempotency": map[string]any{"mode": "none"}})
	l7yWant(t, "neither", l7yLint(t, nil, n), "LD-004", msg, false)
}

func l7yPII(n int) map[string]any {
	ps := map[string]any{}
	for i := 0; i < n; i++ {
		ps["p"+string(rune('0'+i))] = map[string]any{"type": "string", "role": "contact.email", "max_len": jsNumber(50)}
	}
	return ps
}

func TestL7yPersonalDataExpectations(t *testing.T) {
	// the verb names a send: personal data can be sent
	fs := l7yLint(t, nil, l7yDef("a.send_it", l7yPII(1), nil))
	l7yWant(t, "send verb", fs, "LD-005", "personal data can be sent (p0) but effects do not include send", true)
	l7yWant(t, "send verb", fs, "LD-005", "be exported", false)
	// a declared send side effect
	se := l7yDef("a.run", l7yPII(1), map[string]any{"side_effects": []any{map[string]any{"target": "t", "kind": "send"}}})
	l7yWant(t, "side effect", l7yLint(t, nil, se), "LD-005", "personal data can be sent", true)
	// the export verb
	l7yWant(t, "export verb", l7yLint(t, nil, l7yDef("a.export_it", l7yPII(1), nil)), "LD-005", "personal data can be exported (p0)", true)
	// no personal data: a send verb alone says nothing
	l7yWant(t, "no pii", l7yLint(t, nil, l7yDef("a.send_it", map[string]any{}, nil)), "LD-005", "personal data", false)
	// the parameters are listed in sorted order
	l7yWant(t, "order", l7yLint(t, nil, l7yDef("a.send_it", l7yPII(10), nil)), "LD-005",
		"(p0, p1, p2, p3, p4, p5, p6, p7, p8, p9)", true)
}

func TestL7yReadOnlyActionTakingCodeOrCredential(t *testing.T) {
	cmd := map[string]any{"c": map[string]any{"type": "string", "role": "code.command", "max_len": jsNumber(50)}}
	sql := map[string]any{"q": map[string]any{"type": "string", "role": "query.sql", "max_len": jsNumber(50)}}
	cred := map[string]any{"k": map[string]any{"type": "string", "max_len": jsNumber(50), "tags": []any{"credential"}}}
	ro := map[string]any{"effects": []any{"read"}}
	const code = "takes code or a query it cannot prove read-only"
	l7yWant(t, "command", l7yLint(t, nil, l7yDef("a.b", cmd, ro)), "LD-013", code, true)
	l7yWant(t, "sql", l7yLint(t, nil, l7yDef("a.b", sql, ro)), "LD-013", code, true)
	l7yWant(t, "credential", l7yLint(t, nil, l7yDef("a.b", cred, ro)), "LD-013", "a read-only action handles a credential", true)
	sandboxed := map[string]any{"effects": []any{"read"}, "context": []any{"sandbox_attested"}}
	l7yWant(t, "sandboxed", l7yLint(t, nil, l7yDef("a.b", cmd, sandboxed)), "LD-013", code, false)
	// a write may take them
	l7yWant(t, "write command", l7yLint(t, nil, l7yDef("a.b", cmd, nil)), "LD-013", code, false)
	l7yWant(t, "write credential", l7yLint(t, nil, l7yDef("a.b", cred, nil)), "LD-013", "handles a credential", false)
}

func TestL7yDescriptionLengthBoundary(t *testing.T) {
	const msg = "description is longer than 400 bytes"
	mk := func(n int) map[string]any {
		return l7yDef("a.b", map[string]any{}, map[string]any{"description": strings.Repeat("a", n)})
	}
	l7yWant(t, "400", l7yLint(t, nil, mk(400)), "LW-001", msg, false)
	l7yWant(t, "401", l7yLint(t, nil, mk(401)), "LW-001", msg, true)
}

func TestL7ySarifToolName(t *testing.T) {
	name := func(tool map[string]any) any {
		r := ActionToSarif(nil, tool)
		run := r["runs"].([]any)[0].(map[string]any)
		return run["tool"].(map[string]any)["driver"].(map[string]any)["name"]
	}
	if got := name(map[string]any{"name": "mytool"}); got != "mytool" {
		t.Fatalf("got %v", got)
	}
	if got := name(map[string]any{"name": nil}); got != "pca actions lint" {
		t.Fatalf("got %v", got)
	}
}

func TestL7yNameGroupWinnerIsTheMostUsed(t *testing.T) {
	fs := l7yLint(t, nil, l7yDef("a.create_x", map[string]any{}, nil), l7yDef("a.create_y", map[string]any{}, nil), l7yDef("a.add_z", map[string]any{}, nil))
	l7yWant(t, "majority", fs, "LW-008", "uses 'add_' where its siblings use 'create_'", true)
	l7yWant(t, "majority", fs, "LW-008", "uses 'create_' where", false)
}

func TestL7yNameGroupTieGoesToTheSmallest(t *testing.T) {
	fs := l7yLint(t, nil, l7yDef("a.create_x", map[string]any{}, nil), l7yDef("a.make_y", map[string]any{}, nil))
	l7yWant(t, "tie", fs, "LW-008", "uses 'make_' where its siblings use 'create_'", true)
	l7yWant(t, "tie", fs, "LW-008", "uses 'create_' where", false)
}
