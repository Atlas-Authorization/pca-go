package pca

import (
	"fmt"
	"strings"
	"testing"
)

func l4bAisRules(mod func(rule map[string]any)) map[string]any {
	rule := map[string]any{"id": "SR-001", "note": "n", "match": map[string]any{"methods": []any{"GET"}}, "adds": []any{"pca.destructive"}}
	if mod != nil {
		mod(rule)
	}
	return map[string]any{"v": jsNumber(1), "kind": ActionSuggestRulesKind, "version": "1.0.0", "rules": []any{rule}}
}

func l4bAisList(n int, s string) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func l4bAisMatch(rule map[string]any) map[string]any { return rule["match"].(map[string]any) }

func TestL4bAisBaselineRulesAreAccepted(t *testing.T) {
	if e := ActionSuggestRulesError(l4bAisRules(nil), nil); e != "" {
		t.Fatalf("baseline refused: %q", e)
	}
}

func TestL4bAisVersionMarkerMustBeTheNumberOne(t *testing.T) {
	for _, v := range []any{"1", true, jsNumber(2), nil} {
		r := l4bAisRules(nil)
		r["v"] = v
		if e := ActionSuggestRulesError(r, nil); e != "not a suggest-rules document (v 1)" {
			t.Errorf("v %v: %q", v, e)
		}
	}
}

func TestL4bAisVersionMustBeSemver(t *testing.T) {
	for _, v := range []any{"1.0", "1.0.0.0", "a.b.c", 1.0, nil} {
		r := l4bAisRules(nil)
		r["version"] = v
		if e := ActionSuggestRulesError(r, nil); e != "version must be semver" {
			t.Errorf("version %v: %q", v, e)
		}
	}
}

func TestL4bAisNoteLengthBounds(t *testing.T) {
	for n, want := range map[int]string{0: "SR-001: note must be 1..200 characters", 1: "", 200: "", 201: "SR-001: note must be 1..200 characters"} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { rule["note"] = strings.Repeat("n", n) }), nil)
		if e != want {
			t.Errorf("note length %d: %q", n, e)
		}
	}
	e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { delete(rule, "note") }), nil)
	if e != "SR-001: note must be 1..200 characters" {
		t.Errorf("missing note: %q", e)
	}
	e = ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { rule["note"] = 5.0 }), nil)
	if e != "SR-001: note must be 1..200 characters" {
		t.Errorf("non-string note: %q", e)
	}
}

func TestL4bAisListAndStringBounds(t *testing.T) {
	bad := "SR-001: match.name_tokens must be 1..64 short strings"
	for n, want := range map[int]string{0: bad, 1: "", 64: "", 65: bad} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { l4bAisMatch(rule)["name_tokens"] = l4bAisList(n, "tok") }), nil)
		if e != want {
			t.Errorf("%d tokens: %q", n, e)
		}
	}
	for n, want := range map[int]string{1: "", 64: "", 65: bad, 0: bad} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { l4bAisMatch(rule)["name_tokens"] = []any{strings.Repeat("t", n)} }), nil)
		if e != want {
			t.Errorf("token of %d characters: %q", n, e)
		}
	}
	e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { l4bAisMatch(rule)["name_tokens"] = []any{"ok", 5.0} }), nil)
	if e != bad {
		t.Errorf("non-string token: %q", e)
	}
}

func TestL4bAisEffectsListBounds(t *testing.T) {
	bad := "SR-001: match.effects must be a list of effects"
	for n, want := range map[int]string{0: bad, 12: "", 13: bad} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { l4bAisMatch(rule)["effects"] = l4bAisList(n, "eff") }), nil)
		if e != want {
			t.Errorf("%d effects: %q", n, e)
		}
	}
}

func TestL4bAisPathReLengthBounds(t *testing.T) {
	bad := "SR-001: path_re must be 1..128 characters"
	for n, want := range map[int]string{0: bad, 1: "", 128: "", 129: bad} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { l4bAisMatch(rule)["path_re"] = strings.Repeat("a", n) }), nil)
		if e != want {
			t.Errorf("path_re of %d characters: %q", n, e)
		}
	}
}

func TestL4bAisAddsCountBounds(t *testing.T) {
	bad := "SR-001: adds must be 1..16 entries"
	for n, want := range map[int]string{0: bad, 16: "", 17: bad} {
		e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { rule["adds"] = l4bAisList(n, "pca.destructive") }), nil)
		if e != want {
			t.Errorf("%d adds: %q", n, e)
		}
	}
}

func TestL4bAisTagsAndRolesNeedAParamMatcher(t *testing.T) {
	e := ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { rule["adds"] = []any{"tag:pii"} }), nil)
	if e != "SR-001: a tag needs a param matcher" {
		t.Errorf("tag without matcher: %q", e)
	}
	e = ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { rule["adds"] = []any{"money.amount"} }), nil)
	if e != "SR-001: a role needs a param matcher" {
		t.Errorf("role without matcher: %q", e)
	}
	withParam := func(rule map[string]any) { l4bAisMatch(rule)["param_names"] = []any{"x"} }
	for _, add := range []string{"tag:pii", "money.amount"} {
		e = ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { withParam(rule); rule["adds"] = []any{add} }), nil)
		if e != "" {
			t.Errorf("%s with matcher: %q", add, e)
		}
	}
	e = ActionSuggestRulesError(l4bAisRules(func(rule map[string]any) { withParam(rule); rule["adds"] = []any{"tag:nope"} }), nil)
	if e != "SR-001: unknown tag 'tag:nope'" {
		t.Errorf("unknown tag: %q", e)
	}
}

func l4bAisSeed() []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = byte(i + 1)
	}
	return s
}

func TestL4bAisVerifyRulesPinLookup(t *testing.T) {
	signed, err := ActionSignRules(l4bAisRules(nil), "k1", l4bAisSeed())
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := KeyPairFromSeed(l4bAisSeed())
	good := map[string]any{"kid": "k1", "pk": kp.Public}
	if r := ActionVerifyRules(signed, []any{good}); r["ok"] != true {
		t.Fatalf("signed set: %v", r)
	}
	// the first pin with the kid decides: a later pin with the same kid and another key is never consulted
	other := map[string]any{"kid": "k1", "pk": "AAAA"}
	if r := ActionVerifyRules(signed, []any{good, other}); r["ok"] != true {
		t.Fatalf("first pin must win: %v", r)
	}
	// a signature without a kid matches no pin, not even a pin whose kid is null
	nokid := map[string]any{}
	for k, v := range signed {
		nokid[k] = v
	}
	sig := map[string]any{}
	for k, v := range signed["sig"].(map[string]any) {
		sig[k] = v
	}
	delete(sig, "kid")
	nokid["sig"] = sig
	r := ActionVerifyRules(nokid, []any{map[string]any{"kid": nil, "pk": kp.Public}})
	if r["ok"] != false || r["reason"] != "no pinned rules key 'undefined'" {
		t.Fatalf("kid-less signature: %v", r)
	}
}

func TestL4bAisSealAndSignRefuseANonCanonicalRuleSet(t *testing.T) {
	bad := l4bAisRules(func(rule map[string]any) { rule["note"] = "\xed\xa0\x80" })
	if e := ActionSuggestRulesError(bad, nil); e != "" {
		t.Fatalf("the rule set must pass validation: %q", e)
	}
	if _, err := ActionRulesDigest(bad); err == nil {
		t.Fatal("digest of a non-canonical rule set")
	}
	if _, err := ActionSealRules(bad); err == nil {
		t.Fatal("seal of a non-canonical rule set")
	}
	if _, err := ActionSignRules(bad, "k", l4bAisSeed()); err == nil {
		t.Fatal("sign of a non-canonical rule set")
	}
}

func TestL4bAisStemKeepsLengthAfterPluralRemoval(t *testing.T) {
	for in, want := range map[string]string{"things": "thing", "boxes": "box", "classes": "class", "watches": "watch", "cities": "city"} {
		if got := ActionSuggestStem(in); got != want {
			t.Errorf("stem(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestL4bAisU16Prefix(t *testing.T) {
	smile := "\U0001F600"
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{
		{"a" + smile + "b", 3, "a" + smile},
		{"a" + smile + "b", 2, "a\xed\xa0\xbd"},
		{"a" + smile + "b", 4, "a" + smile + "b"},
		{"\xed\xa0\x80\xed\xb0\x80x", 2, "\U00010000"},
		{"\xed\xaf\xbf\xed\xbf\xbfx", 2, "\U0010FFFF"},
		{"\xed\xb0\x80x", 1, "\xed\xb0\x80"},
		{"\xed\xa0\x80x", 1, "\xed\xa0\x80"},
		{"\xed\xbf\xbfx", 1, "\xed\xbf\xbf"},
		{"\xff", 1, "\xff"},
		{"abc", 2, "ab"},
	} {
		if got := aisU16Prefix(c.s, c.n); got != c.want {
			t.Errorf("aisU16Prefix(%q, %d) = %q, want %q", c.s, c.n, got, c.want)
		}
	}
}

func l4bAisSuggest(t *testing.T, params map[string]any, match map[string]any, adds ...string) map[string]any {
	t.Helper()
	a := make([]any, len(adds))
	for i, s := range adds {
		a[i] = s
	}
	rules := map[string]any{"rules": []any{map[string]any{"id": "SR-001", "match": match, "adds": a}}}
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "params": params, "traits": []any{}}
	res, err := ActionSuggestWithRules(d, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestL4bAisRoleMatcherFiresOnlyOnAParamWithThatRole(t *testing.T) {
	match := map[string]any{"roles": []any{"money.amount"}}
	res := l4bAisSuggest(t, map[string]any{"amt": map[string]any{"type": "integer", "role": "money.amount"}}, match, "pca.destructive")
	if fmt.Sprint(res["fired"]) != "[SR-001]" || fmt.Sprint(res["traits"]) != "[pca.destructive]" {
		t.Fatalf("with the role: %v", res)
	}
	for _, params := range []map[string]any{
		{"amt": map[string]any{"type": "integer"}},
		{"amt": map[string]any{"type": "integer", "role": "money.fee"}},
		{},
	} {
		res = l4bAisSuggest(t, params, match, "pca.destructive")
		if fmt.Sprint(res["fired"]) != "[]" || fmt.Sprint(res["traits"]) != "[]" {
			t.Fatalf("without the role %v: %v", params, res)
		}
	}
}

func TestL4bAisPathReMustCompile(t *testing.T) {
	rules := map[string]any{"rules": []any{map[string]any{"id": "SR-001", "match": map[string]any{"path_re": "("}, "adds": []any{"pca.destructive"}}}}
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "params": map[string]any{}, "traits": []any{}, "http": map[string]any{"method": "GET", "path": "/a"}}
	_, err := ActionSuggestWithRules(d, rules, nil)
	if err == nil || strings.HasPrefix(err.Error(), "suggest:") {
		t.Fatalf("want the compile error itself, got %v", err)
	}
}

func TestL4bAisTagsAreSuggestedPerMatchedParam(t *testing.T) {
	res := l4bAisSuggest(t, map[string]any{"card": map[string]any{"type": "string"}, "memo": map[string]any{"type": "string"}},
		map[string]any{"param_names": []any{"card"}}, "tag:pci")
	tags, _ := res["tags"].(map[string]any)
	if len(tags) != 1 || fmt.Sprint(tags["card"]) != "[pci]" {
		t.Fatalf("tags: %v", res["tags"])
	}
}

func l4bAisAdded(t *testing.T, d, s map[string]any) map[string]any {
	t.Helper()
	out, err := ActionApplySuggestion(d, s, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	review, _ := out["review"].(map[string]any)
	by, _ := review["suggested_by"].(map[string]any)
	added, _ := by["added"].(map[string]any)
	return added
}

func TestL4bAisApplySuggestionTagBookkeeping(t *testing.T) {
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{"p": map[string]any{"type": "string", "tags": []any{"pii"}}}}
	// a tag the param already has is not recorded as added
	added := l4bAisAdded(t, d, map[string]any{"tags": map[string]any{"p": []any{"pii"}}})
	if tags, _ := added["tags"].(map[string]any); len(tags) != 0 {
		t.Fatalf("nothing was added: %v", added["tags"])
	}
	added = l4bAisAdded(t, d, map[string]any{"tags": map[string]any{"p": []any{"pii", "phi"}}})
	if tags, _ := added["tags"].(map[string]any); len(tags) != 1 || fmt.Sprint(tags["p"]) != "[phi]" {
		t.Fatalf("only the fresh tag: %v", added["tags"])
	}
	// the tags an earlier suggestion added stay recorded
	d2 := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{},
		"review": map[string]any{"state": "suggested", "suggested_by": map[string]any{"added": map[string]any{"traits": []any{}, "roles": map[string]any{}, "tags": map[string]any{"q": []any{"x"}}}}}}
	added = l4bAisAdded(t, d2, map[string]any{})
	if tags, _ := added["tags"].(map[string]any); fmt.Sprint(tags["q"]) != "[x]" {
		t.Fatalf("earlier tags: %v", added["tags"])
	}
}

func TestL4bAisDefaultRulesCarryNoDigestAndKeepTheirKeyOrder(t *testing.T) {
	v, err := ActionImportDefaultRules()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, k := range jsKeys(v.(map[string]any)) {
		if k != "digest" {
			want = append(want, k)
		}
	}
	got := ActionDefaultRules()
	if _, has := got["digest"]; has {
		t.Fatal("the shared rule set must not carry the digest")
	}
	if _, has := got["rules"]; !has {
		t.Fatal("the shared rule set carries the rules")
	}
	if strings.Join(jsKeys(got), ",") != strings.Join(want, ",") {
		t.Fatalf("key order %v, want %v", jsKeys(got), want)
	}
}
