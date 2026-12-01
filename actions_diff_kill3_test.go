package pca

import (
	"strings"
	"testing"
)

func p7xDefWith(extra map[string]any) map[string]any {
	return k16xDef("one", map[string]any{}, extra)
}

func p7xParamDiff(x, y map[string]any) (wide, narrow, incomp []string) {
	adParamDiff("p", x, y, &wide, &narrow, &incomp)
	return
}

func p7xJoin(rs []string) string { return strings.Join(rs, " | ") }

func TestP7xActionIDPatternContainsGarbageOuter(t *testing.T) {
	if !ActionIDPatternContains(nil, adPat("", "", 0, 0)) {
		t.Error("a non-object outer reads as an empty prefix and class with the length range 0..0")
	}
	if ActionIDPatternContains(adPat("", "hex", 0, 128), "*") {
		t.Error("a pattern never contains the wildcard")
	}
}

func TestP7xAdSameJSONErrorsAreNotEqual(t *testing.T) {
	bad := struct{}{}
	if adSameJSON(bad, true, bad, true) {
		t.Error("an unserializable value is never the same")
	}
	if adSameJSON(map[string]any{"a": bad}, true, map[string]any{"a": bad}, true) {
		t.Error("an unserializable member makes the objects differ")
	}
	if adSameJSON([]any{bad}, true, []any{bad}, true) {
		t.Error("an unserializable element makes the arrays differ")
	}
}

func TestP7xAdSameJSONIndexKeysCount(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	if adSameJSON(map[string]any{"1": n(1)}, true, map[string]any{"1": n(2)}, true) {
		t.Error("an array-index member is part of the document")
	}
}

func TestP7xAdSameJSONOrderedMembers(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	if !adSameJSON(eatOrdered{{"a", n(1)}}, true, map[string]any{"a": n(1)}, true) {
		t.Error("an ordered object is the object with the same members")
	}
}

func TestP7xAdStringifySortedText(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	var sb strings.Builder
	m := map[string]any{"b": n(1), "10": n(2), "2": n(3), "a": n(4)}
	if err := adStringifySorted(&sb, m); err != nil {
		t.Fatal(err)
	}
	if got := sb.String(); got != `{"2":3,"10":2,"a":4,"b":1}` {
		t.Errorf("index keys ascending first, then the others: %s", got)
	}
}

func TestP7xAdDomainContainsDurationDefaults(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	if adDomainContains(map[string]any{"type": "duration", "min": n(1)}, map[string]any{"type": "duration"}) {
		t.Error("an inner duration without a minimum starts at 0, below an outer minimum of 1")
	}
	if !adDomainContains(map[string]any{"type": "duration"}, map[string]any{"type": "duration"}) {
		t.Error("two unbounded durations contain each other")
	}
}

func TestP7xDiffScopeOneToSet(t *testing.T) {
	p := map[string]any{}
	res, err := ActionDiffDefs(k16xDef("one", p, nil), k16xDef("set", p, nil), coreRegistry, nil)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "resource.scope: widen") {
		t.Errorf("one to set widens: %v", rs)
	}
}

func TestP7xDiffIdempotencyRanks(t *testing.T) {
	idem := func(mode, param string) map[string]any {
		i := map[string]any{"mode": mode}
		if param != "" {
			i["param"] = param
		}
		return map[string]any{"idempotency": i}
	}
	ps := map[string]any{"p": map[string]any{"type": "string"}, "q": map[string]any{"type": "string"}}
	diff := func(a, b map[string]any) []string {
		res, err := ActionDiffDefs(k16xDef("one", ps, a), k16xDef("one", ps, b), coreRegistry, nil)
		return k16xReasons(t, res, err)
	}
	if rs := diff(idem("none", ""), idem("natural", "")); !k16xHas(rs, "idempotency: narrow") {
		t.Errorf("none to natural narrows: %v", rs)
	}
	if rs := diff(idem("natural", ""), idem("key_param", "p")); !k16xHas(rs, "idempotency: narrow") {
		t.Errorf("natural to key_param narrows: %v", rs)
	}
	if rs := diff(idem("key_param", "p"), idem("key_param", "q")); !k16xHas(rs, "idempotency: incomparable") {
		t.Errorf("another key param is incomparable: %v", rs)
	}
	if rs := diff(idem("key_param", "p"), idem("key_param", "p")); k16xHas(rs, "idempotency: incomparable") {
		t.Errorf("the same key param is the same: %v", rs)
	}
}

func TestP7xDiffTopTraitClosureError(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["zz_bad"] = TraitDef{ID: "zz_bad", Implies: []string{"nope"}}
	d := p7xDefWith(nil)
	if _, err := ActionDiffDefs(d, d, reg, nil); err == nil || !strings.Contains(err.Error(), "unknown_trait") {
		t.Errorf("a registry whose trait implies an unknown trait fails the effective closure: %v", err)
	}
}

func TestP7xAuthoringUnknownTraitIsAnErrorOnEitherSide(t *testing.T) {
	bad := p7xDefWith(map[string]any{"traits": []any{"no.such.trait"}})
	good := p7xDefWith(nil)
	if _, err := ActionDiffDefsAuthoring(bad, good, coreRegistry); err == nil || !strings.Contains(err.Error(), "unknown_trait") {
		t.Errorf("an unknown trait on the old def: %v", err)
	}
	if _, err := ActionDiffDefsAuthoring(good, bad, coreRegistry); err == nil || !strings.Contains(err.Error(), "unknown_trait") {
		t.Errorf("an unknown trait on the new def: %v", err)
	}
}

func TestP7xAuthoringEffectsAndTraits(t *testing.T) {
	two := p7xDefWith(map[string]any{"effects": []any{"read", "create"}})
	one := p7xDefWith(nil)
	res, err := ActionDiffDefsAuthoring(two, one, coreRegistry)
	rs := k16xReasons(t, res, err)
	if !k16xHas(rs, "widen: effect create removed") || k16xHas(rs, "widen: effect read removed") {
		t.Errorf("only the dropped effect is reported: %v", rs)
	}
	res, err = ActionDiffDefsAuthoring(one, two, coreRegistry)
	rs = k16xReasons(t, res, err)
	if !k16xHas(rs, "narrow: effect create added") || k16xHas(rs, "narrow: effect read added") {
		t.Errorf("only the added effect is reported: %v", rs)
	}
	both := p7xDefWith(map[string]any{"traits": []any{"pca.bulk", "pca.pii_access"}})
	bulk := p7xDefWith(map[string]any{"traits": []any{"pca.bulk"}})
	res, err = ActionDiffDefsAuthoring(both, bulk, coreRegistry)
	rs = k16xReasons(t, res, err)
	if !k16xHas(rs, "widen: declared trait pca.pii_access removed") || k16xHas(rs, "widen: declared trait pca.bulk removed") {
		t.Errorf("only the dropped trait is reported: %v", rs)
	}
	more := p7xDefWith(map[string]any{"traits": []any{"pca.bulk", "pca.persistence"}})
	res, err = ActionDiffDefsAuthoring(bulk, more, coreRegistry)
	rs = k16xReasons(t, res, err)
	if !k16xHas(rs, "narrow: declared trait pca.persistence added") || k16xHas(rs, "narrow: declared trait pca.bulk added") {
		t.Errorf("only the added trait is reported: %v", rs)
	}
}

func TestP7xAuthoringReversibilityAndScope(t *testing.T) {
	irr := p7xDefWith(map[string]any{"reversibility": "irreversible"})
	rev := p7xDefWith(map[string]any{"reversibility": "reversible"})
	res, err := ActionDiffDefsAuthoring(irr, rev, coreRegistry)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "widen: reversibility lowered (irreversible to reversible)") {
		t.Errorf("%v", rs)
	}
	res, err = ActionDiffDefsAuthoring(rev, irr, coreRegistry)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "narrow: reversibility raised (reversible to irreversible)") {
		t.Errorf("%v", rs)
	}
	p := map[string]any{}
	res, err = ActionDiffDefsAuthoring(k16xDef("global", p, nil), k16xDef("tenant", p, nil), coreRegistry)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "narrow: resource scope narrowed") {
		t.Errorf("global to tenant narrows: %v", rs)
	}
}

func TestP7xAuthoringParamsAdded(t *testing.T) {
	none := k16xDef("one", map[string]any{}, nil)
	added := k16xDef("one", map[string]any{
		"r": map[string]any{"type": "string", "required": true},
		"o": map[string]any{"type": "string", "required": false},
	}, nil)
	res, err := ActionDiffDefsAuthoring(none, added, coreRegistry)
	rs := k16xReasons(t, res, err)
	if !k16xHas(rs, "narrow: required param r added") || !k16xHas(rs, "widen: optional param o added") {
		t.Errorf("%v", rs)
	}
	if k16xHas(rs, "widen: optional param r added") || k16xHas(rs, "narrow: required param o added") {
		t.Errorf("a param is reported once, by its own kind: %v", rs)
	}
	if res["breaking"] != true {
		t.Errorf("a required param added breaks callers")
	}
	same, err := ActionDiffDefsAuthoring(added, added, coreRegistry)
	if rs = k16xReasons(t, same, err); len(rs) != 0 || same["breaking"] != false {
		t.Errorf("params present on both sides are not added: %v", rs)
	}
}

func TestP7xAuthoringReviewConfirmed(t *testing.T) {
	conf := p7xDefWith(map[string]any{"review": map[string]any{"state": "confirmed"}})
	res, err := ActionDiffDefsAuthoring(conf, conf, coreRegistry)
	if rs := k16xReasons(t, res, err); len(rs) != 0 {
		t.Errorf("a def that stays confirmed has no review reason: %v", rs)
	}
	pend := p7xDefWith(map[string]any{"review": map[string]any{"state": "pending"}})
	res, err = ActionDiffDefsAuthoring(conf, pend, coreRegistry)
	if rs := k16xReasons(t, res, err); !k16xHas(rs, "narrow: review state left confirmed") {
		t.Errorf("leaving confirmed narrows: %v", rs)
	}
}

func TestP7xParamDiffMinRemovedIsWider(t *testing.T) {
	wide, narrow, incomp := p7xParamDiff(map[string]any{"type": "integer", "min": jsNumber(5)}, map[string]any{"type": "integer"})
	if p7xJoin(wide) != "param p: min 5 to undefined" || len(narrow) != 0 || len(incomp) != 0 {
		t.Errorf("a removed minimum is unbounded below: wide=%v narrow=%v incomp=%v", wide, narrow, incomp)
	}
	wide, narrow, _ = p7xParamDiff(map[string]any{"type": "integer"}, map[string]any{"type": "integer", "min": jsNumber(5)})
	if p7xJoin(narrow) != "param p: min undefined to 5" || len(wide) != 0 {
		t.Errorf("an added minimum narrows: wide=%v narrow=%v", wide, narrow)
	}
}

func TestP7xParamDiffNilMaxEqualsAbsent(t *testing.T) {
	wide, narrow, _ := p7xParamDiff(map[string]any{"type": "integer", "max": nil}, map[string]any{"type": "integer"})
	if len(wide) != 0 || p7xJoin(narrow) != "param p: max undefined to undefined" {
		t.Errorf("a null maximum ranks like an absent one, so it is not wider: wide=%v narrow=%v", wide, narrow)
	}
}

func TestP7xParamDiffValuesPresence(t *testing.T) {
	vs := func(v ...any) map[string]any { return map[string]any{"type": "string", "values": v} }
	wide, narrow, _ := p7xParamDiff(vs("a"), map[string]any{"type": "string"})
	if p7xJoin(wide) != "param p: values unrestricted" || len(narrow) != 0 {
		t.Errorf("values dropped: wide=%v narrow=%v", wide, narrow)
	}
	wide, narrow, _ = p7xParamDiff(map[string]any{"type": "string"}, vs("a"))
	if p7xJoin(narrow) != "param p: values restricted" || len(wide) != 0 {
		t.Errorf("values added: wide=%v narrow=%v", wide, narrow)
	}
	wide, narrow, _ = p7xParamDiff(vs("a"), vs("a", "b"))
	if p7xJoin(wide) != "param p: values added (b)" || len(narrow) != 0 {
		t.Errorf("a value added to a list: wide=%v narrow=%v", wide, narrow)
	}
}

func TestP7xParamDiffProvenanceSensitivityRole(t *testing.T) {
	_, narrow, _ := p7xParamDiff(map[string]any{"type": "string"}, map[string]any{"type": "string", "provenance_min": "first_party"})
	if p7xJoin(narrow) != "param p: provenance_min tightened" {
		t.Errorf("tightened: %v", narrow)
	}
	_, narrow, _ = p7xParamDiff(map[string]any{"type": "string", "sensitivity": "free"}, map[string]any{"type": "string", "sensitivity": "critical"})
	if !k16xHas(narrow, "param p: sensitivity raised") {
		t.Errorf("raised: %v", narrow)
	}
	_, narrow, _ = p7xParamDiff(map[string]any{"type": "string", "role": "contact.email"}, map[string]any{"type": "string", "role": "money.amount"})
	if !k16xHas(narrow, "param p: role changed to a higher-floor role") {
		t.Errorf("a role with a higher sensitivity floor: %v", narrow)
	}
}
