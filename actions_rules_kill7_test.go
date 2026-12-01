package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// p1xArDef is a def with a resource, so it can be digested.
func p1xArDef(params map[string]any) map[string]any {
	return map[string]any{"v": 1, "kind": "pca-action-def", "verb": "pay.send", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "rt", "id": "*", "scope": "one"}, "params": params}
}

func TestP1xRulesShapeRefusals(t *testing.T) {
	d := l7zRbDef()
	dom := []any{"example.com"}
	cases := []struct {
		name  string
		rules map[string]any
		want  string
	}{
		{"recipients not an object", map[string]any{"recipients": 5.0}, "rules.recipients must be an object"},
		{"recipients unknown member", map[string]any{"recipients": map[string]any{"param": "to", "domains": dom, "bogus": 1.0}}, "rules.recipients: unknown member 'bogus'"},
		{"empty domain list", map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{}}}, "rules.recipients.domains is a list of lowercase domain names"},
		{"empty address list", map[string]any{"recipients": map[string]any{"param": "to", "addresses": []any{}}}, "rules.recipients.addresses is a list of lowercase email addresses"},
		{"example not an object", map[string]any{"required": []any{"to"}, "examples": []any{5.0}}, "rules.examples[0] must be an object"},
		{"example without params", map[string]any{"required": []any{"to"}, "examples": []any{map[string]any{"expect": "allow"}}}, "rules.examples[0].params must be an object"},
	}
	for _, c := range cases {
		if got := ActionBusinessRulesError(d, c.rules); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestP1xRulesListParamMaxItemsBounds(t *testing.T) {
	rules := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{"example.com"}}}
	def := func(n float64) map[string]any {
		return map[string]any{"verb": "pay.send", "params": map[string]any{"to": map[string]any{"type": "array", "items": "string", "max_items": n}}}
	}
	for _, n := range []float64{0, 1, 64} {
		if e := ActionBusinessRulesError(def(n), rules); e != "" {
			t.Errorf("max_items %v: %q", n, e)
		}
	}
	if e := ActionBusinessRulesError(def(65), rules); !strings.Contains(e, "needs max_items <= 64") {
		t.Errorf("max_items 65: %q", e)
	}
}

func TestP1xActionMinorUnitsErrorReturnsZero(t *testing.T) {
	n, err := ActionMinorUnits("abc", 2, "at")
	if err == nil || n != 0 {
		t.Fatalf("got %d %v", n, err)
	}
}

func TestP1xActionClockAtRefusesUnusableTimes(t *testing.T) {
	if k := ActionClockAt(0.0, "UTC"); k == nil {
		t.Fatal("a valid time in UTC has a clock")
	}
	for _, now := range []any{"0", math.NaN(), math.Inf(1), math.Inf(-1), 8.64e15 + 1} {
		if k := ActionClockAt(now, "UTC"); k != nil {
			t.Errorf("%v gave a clock: %v", now, k)
		}
	}
}

func TestP1xRuleIDKeepsExactly64Units(t *testing.T) {
	if got := rbRuleID(strings.Repeat("c", 65)); got != strings.Repeat("c", 64) {
		t.Errorf("65 units: %d %q", len(got), got)
	}
}

func TestP1xDayIdxUnknownIsMinusOne(t *testing.T) {
	if got := rbDayIdx("xyz"); got != -1 {
		t.Errorf("got %d", got)
	}
	if got := rbDayIdx("sun"); got != 0 {
		t.Errorf("sun: %d", got)
	}
}

func TestP1xParseUTCRefusalReturnsZero(t *testing.T) {
	for _, v := range []any{42, "nonsense", "2026-13-10T00:00:00Z"} {
		if got, ok := rbParseUTC(v); ok || got != 0 {
			t.Errorf("%v: %v %v", v, got, ok)
		}
	}
}

func TestP1xMinsJSShortAndLongText(t *testing.T) {
	if got := rbMinsJS("9"); got != 540 {
		t.Errorf("one character: %v", got)
	}
	if got := rbMinsJS(""); got != 0 {
		t.Errorf("empty: %v", got)
	}
	if got := rbMinsJS("09:001"); got != 540 {
		t.Errorf("minutes are two characters: %v", got)
	}
}

func TestP1xMeetOfAnUnknownDecisionDenies(t *testing.T) {
	for _, c := range [][3]string{{"allow", "bogus", "deny"}, {"bogus", "allow", "deny"}, {"allow", "escalate", "escalate"}, {"deny", "allow", "deny"}} {
		if got := rbMeet(c[0], c[1]); got != c[2] {
			t.Errorf("meet(%s, %s) = %s", c[0], c[1], got)
		}
	}
}

func TestP1xRulesContextSubject(t *testing.T) {
	c := map[string]any{"verb": "v"}
	for _, in := range []map[string]any{{}, {"subject": nil}} {
		if s, ok := rbContext(c, in)["subject"].(map[string]any); !ok || len(s) != 0 {
			t.Errorf("default subject for %v: %#v", in, rbContext(c, in)["subject"])
		}
	}
	in := map[string]any{"subject": map[string]any{"id": "u1"}}
	if s, ok := rbContext(c, in)["subject"].(map[string]any); !ok || s["id"] != "u1" {
		t.Errorf("given subject: %#v", rbContext(c, in)["subject"])
	}
}

func TestP1xCompileReasonOfExactly256IsKept(t *testing.T) {
	reasonOf := func(n int) string {
		addr := strings.Repeat("a", 10) + "@" + strings.Repeat("b", n)
		out, err := ActionCompileBusinessRules(l7zRbDef(), map[string]any{"recipients": map[string]any{"param": "to", "addresses": []any{addr}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out["tighten"].([]any) {
			if m := r.(map[string]any); m["id"] == "recipients" {
				return m["reason"].(string)
			}
		}
		t.Fatal("no recipients rule")
		return ""
	}
	full := "to may only name " + strings.Repeat("a", 10) + "@" + strings.Repeat("b", 228)
	if len(full) != 256 {
		t.Fatalf("fixture length %d", len(full))
	}
	if got := reasonOf(228); got != full {
		t.Errorf("a 256-unit reason is not shortened: %d %q", len(got), got)
	}
	if got := reasonOf(229); len(got) != 256 || !strings.HasSuffix(got, "...") {
		t.Errorf("a 257-unit reason is shortened: %d", len(got))
	}
}

func TestP1xLintOfCleanRulesIsEmptyNotNil(t *testing.T) {
	d := p1xArDef(map[string]any{"to": map[string]any{"type": "string"}})
	out := ActionLintBusinessRules(d, map[string]any{"required": []any{"to"}})
	if out == nil || len(out) != 0 {
		t.Fatalf("got %#v", out)
	}
}

// A currency parameter without a values list gives no basis for LR-002.
func TestP1xLintUnlistedCurrencyParamIsNotAContradiction(t *testing.T) {
	d := p1xArDef(map[string]any{
		"amt": map[string]any{"type": "integer", "role": "money.amount", "unit": map[string]any{"kind": "money", "ccy": map[string]any{"from": "ccy"}, "exp": 2}},
		"ccy": map[string]any{"type": "string"},
	})
	out := ActionLintBusinessRules(d, map[string]any{"amount": map[string]any{"max": map[string]any{"USD": "10.00"}}})
	for _, x := range out {
		if m := x.(map[string]any); m["rule"] == "LR-002" {
			t.Errorf("unexpected finding: %v", m)
		}
	}
}

func TestP1xCompileRefusesWhatCannotBeDigested(t *testing.T) {
	good := p1xArDef(map[string]any{"text": map[string]any{"type": "string"}})
	rules := map[string]any{"required": []any{"text"}}
	if _, err := ActionCompileBusinessRules(good, rules); err != nil {
		t.Fatalf("control: %v", err)
	}
	bad := p1xArDef(map[string]any{"text": map[string]any{"type": "string", "x": math.NaN()}})
	if _, err := ActionCompileBusinessRules(bad, rules); err == nil || !strings.Contains(err.Error(), "non-finite") {
		t.Errorf("a def that cannot be digested: %v", err)
	}
	exp := map[string]any{"rate": []any{map[string]any{"max": json.Number("1e3"), "per": "hour"}}}
	if _, err := ActionCompileBusinessRules(good, exp); err == nil || !strings.Contains(err.Error(), "canonicalize") {
		t.Errorf("rules that cannot be digested: %v", err)
	}
}

func p1xPins() map[string]any {
	return map[string]any{"keys": []any{map[string]any{"kid": "k1", "pk": strings.Repeat("A", 43), "roles": []any{"reviewer"}}}}
}

func TestP1xRulesReviewErrorNeverPanics(t *testing.T) {
	d := map[string]any{"verb": "pay.send", "params": map[string]any{}} // no resource: digesting it panics
	got := ActionRulesReviewError(map[string]any{"verb": "pay.send"}, d, map[string]any{}, p1xPins())
	if !strings.HasPrefix(got, "malformed rules review: ") {
		t.Errorf("got %q", got)
	}
}

func TestP1xRulesReviewErrorUndigestableRules(t *testing.T) {
	d := p1xArDef(map[string]any{})
	dd, err := defDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]any{"rate": []any{map[string]any{"max": json.Number("1e3"), "per": "hour"}}}
	x := map[string]any{"verb": "pay.send", "def_digest": dd, "rules_digest": "zz"}
	got := ActionRulesReviewError(x, d, rules, p1xPins())
	if !strings.HasPrefix(got, "malformed rules review: canonicalize") {
		t.Errorf("got %q", got)
	}
}

func TestP1xResolveParamRefFailureReturnsNothing(t *testing.T) {
	name, p, err := ActionResolveParamRef(l7zRbDef(), map[string]any{"role": "zz"}, "x")
	if err == nil || name != "" || p != nil {
		t.Fatalf("got %q %v %v", name, p, err)
	}
}
