package pca

import "testing"

func n1wLedger(verb string, params map[string]any) map[string]any {
	return map[string]any{"source": "ledger", "outcome": "allowed", "verb": verb, "resource": "r", "params": params}
}

func n1wSpec(br float64, rev string) map[string]any {
	return map[string]any{"blastRadius": br, "reversibility": rev}
}

func n1wCap(field string, v float64) map[string]any {
	return map[string]any{"field": field, "op": "lte", "value": v}
}

func n1wFindings(res map[string]any) []map[string]any {
	var out []map[string]any
	for _, f := range res["findings"].([]any) {
		out = append(out, f.(map[string]any))
	}
	return out
}

func TestN1wAnlRevWeightAndCommonPrefix(t *testing.T) {
	for in, want := range map[string]float64{"reversible": 1, "rate_limited": 2, "irreversible": 3, "bogus": 0} {
		if got := anlRevWeight(in); got != want {
			t.Errorf("weight(%s) = %v, want %v", in, got, want)
		}
	}
	if anlRevWeight(5.0) != 0 {
		t.Error("a non-string has no weight")
	}
	for _, c := range []struct {
		in   []string
		want string
	}{{nil, ""}, {[]string{"abc", "abd"}, ""}, {[]string{"a/b", "a/c"}, "a/"}, {[]string{"x/y/1", "x/y/2"}, "x/y/"}} {
		if got := anlCommonPrefix(c.in); got != c.want {
			t.Errorf("prefix(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestN1wAnlResolveActionCatalogShapes(t *testing.T) {
	failClosed := func(label string, got map[string]any) {
		t.Helper()
		if got["blastRadius"] != 1 || got["reversibility"] != "irreversible" {
			t.Errorf("%s: want the fail-closed spec, got %v", label, got)
		}
	}
	list := []any{
		map[string]any{"verb": "x", "blastRadius": 0.3, "reversibility": "reversible"},
		map[string]any{"verb": "y", "blastRadius": 0.6, "reversibility": "rate_limited"},
		5.0,
	}
	if got := anlResolveAction(list, "x"); got["blastRadius"] != 0.3 {
		t.Errorf("list x: %v", got)
	}
	if got := anlResolveAction(list, "y"); got["blastRadius"] != 0.6 {
		t.Errorf("list y: %v", got)
	}
	failClosed("list miss", anlResolveAction(list, "w"))
	single := []any{map[string]any{"verb": "x", "blastRadius": 0.3, "reversibility": "reversible"}}
	if got := anlResolveAction(single, "x"); got["blastRadius"] != 0.3 {
		t.Errorf("single list: %v", got)
	}
	m := map[string]any{"x": n1wSpec(0.4, "reversible")}
	if got := anlResolveAction(m, "x"); got["blastRadius"] != 0.4 {
		t.Errorf("map x: %v", got)
	}
	failClosed("map miss", anlResolveAction(m, "w"))
	failClosed("other catalog", anlResolveAction("nope", "x"))
}

func TestN1wAnlNarrowCtxDefaultsParams(t *testing.T) {
	for name, a := range map[string]map[string]any{"absent": {"verb": "a"}, "null": {"verb": "a", "params": nil}} {
		act := anlNarrowCtx(a)["action"].(map[string]any)
		p, ok := act["params"].(map[string]any)
		if !ok || len(p) != 0 {
			t.Errorf("%s: params %v", name, act["params"])
		}
	}
}

func TestN1wSuggestNarrowingNilOptions(t *testing.T) {
	res := anlSuggestNarrowing(map[string]any{"predicates": []any{}}, []any{}, nil)
	if res["used"] != 0 || res["denied"] != 0 {
		t.Fatalf("res: %v", res)
	}
}

func n1wCapPolicy() map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": "a", "where": []any{n1wCap("action.params.n", 100)}}}}
}

func n1wObserve(n int, v float64) []any {
	var obs []any
	for i := 0; i < n; i++ {
		obs = append(obs, n1wLedger("a", map[string]any{"n": v}))
	}
	return obs
}

func TestN1wDefaultMinSamplesIsFive(t *testing.T) {
	if fs := n1wFindings(anlSuggestNarrowing(n1wCapPolicy(), n1wObserve(5, 10), nil)); len(fs) != 1 || fs[0]["kind"] != "unreached-cap" {
		t.Fatalf("five samples must be enough: %v", fs)
	}
	if fs := n1wFindings(anlSuggestNarrowing(n1wCapPolicy(), n1wObserve(4, 10), nil)); len(fs) != 0 {
		t.Fatalf("four samples are too few: %v", fs)
	}
}

func TestN1wCapHalfBoundary(t *testing.T) {
	opts := map[string]any{"minSamples": 1.0}
	if fs := n1wFindings(anlSuggestNarrowing(n1wCapPolicy(), n1wObserve(1, 50), opts)); len(fs) != 0 {
		t.Fatalf("a largest value of exactly half the cap is not unreached: %v", fs)
	}
	if fs := n1wFindings(anlSuggestNarrowing(n1wCapPolicy(), n1wObserve(1, 49), opts)); len(fs) != 1 {
		t.Fatalf("below half the cap is unreached: %v", fs)
	}
}

func TestN1wCapWithNoNumericSamplesThrows(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a", "where": []any{n1wCap("action.params.q.r", 100)}}}}
	obs := []any{n1wLedger("a", map[string]any{"q": map[string]any{"r": 10.0}})}
	defer func() {
		th, ok := recover().(*anlThrow)
		if !ok || th.msg != "max() of an empty sequence" {
			t.Fatalf("want the empty-max throw, got %v", th)
		}
	}()
	anlSuggestNarrowing(policy, obs, map[string]any{"minSamples": 0.0})
}

func TestN1wUnusedPredicateFindings(t *testing.T) {
	opts := map[string]any{"catalog": map[string]any{"unknown.any": n1wSpec(0.2, "reversible"), "x": n1wSpec(0.5, "reversible")}}
	for name, c := range map[string]struct {
		pred   map[string]any
		verb   any
		blast  float64
		detail string
	}{
		"star":        {map[string]any{"verb": "*"}, "*", 0.2, "no observed action used predicate 0 (*)"},
		"empty list":  {map[string]any{"verb": []any{}}, "*", 0.2, "no observed action used predicate 0 (*)"},
		"no verb":     {map[string]any{"resource": "r"}, "*", 0.2, "no observed action used predicate 0 (*)"},
		"null first":  {map[string]any{"verb": []any{nil, "a"}}, "*", 0.2, "no observed action used predicate 0 (, a)"},
		"named":       {map[string]any{"verb": "x"}, "x", 0.5, "no observed action used predicate 0 (x)"},
		"named in list": {map[string]any{"verb": []any{"x", "y"}}, "x", 0.5, "no observed action used predicate 0 (x, y)"},
	} {
		res := anlSuggestNarrowing(map[string]any{"predicates": []any{c.pred}}, []any{}, opts)
		fs := n1wFindings(res)
		if len(fs) != 1 || fs[0]["kind"] != "unused-predicate" {
			t.Errorf("%s: findings %v", name, fs)
			continue
		}
		if fs[0]["verb"] != c.verb || fs[0]["blastRadius"] != c.blast || fs[0]["detail"] != c.detail {
			t.Errorf("%s: %v", name, fs[0])
		}
	}
}

func TestN1wExistingUpperBoundIsNotDuplicated(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a", "where": []any{n1wCap("action.params.n", 10)}}}}
	res := anlSuggestNarrowing(policy, n1wObserve(5, 10), map[string]any{"margin": 0.0, "minSamples": 5.0})
	prop, ok := res["proposal"].(map[string]any)
	if !ok {
		t.Fatalf("no proposal: %v", res)
	}
	where := prop["predicates"].([]any)[0].(map[string]any)["where"].([]any)
	if len(where) != 1 {
		t.Fatalf("a ceiling equal to the existing cap adds nothing: %v", where)
	}
}

func TestN1wUnprovenProposalDefaultReason(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a"}},
		"meet":       []any{map[string]any{"predicates": []any{map[string]any{"verb": "b"}}}},
	}
	res := anlSuggestNarrowing(policy, []any{n1wLedger("a", map[string]any{})}, nil)
	if _, has := res["proposal"]; has {
		t.Fatalf("a proposal that drops the meet cannot be narrower: %v", res)
	}
	if res["reason"] != "the proposal could not be proven narrower than the original" {
		t.Fatalf("reason: %v", res["reason"])
	}
}

func TestN1wAccessRequestKindAndVersionChecked(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		req  map[string]any
		want bool
	}{
		"valid":         {map[string]any{"v": 1, "kind": "pca-access-request"}, true},
		"wrong kind":    {map[string]any{"v": 1, "kind": "other"}, false},
		"wrong version": {map[string]any{"v": 2, "kind": "pca-access-request"}, false},
	} {
		if got := anlVerifyAccessRequest(anlSignAccessRequest(c.req, kp), nil); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
