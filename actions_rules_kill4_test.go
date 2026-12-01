package pca

import (
	"math"
	"strconv"
	"strings"
	"testing"
)

func n5wExamples(n int) map[string]any {
	ex := make([]any, n)
	for i := range ex {
		ex[i] = map[string]any{"params": map[string]any{}, "expect": "allow"}
	}
	return map[string]any{"examples": ex}
}

func TestN5wRulesExamplesCap(t *testing.T) {
	d := l7zRbDef()
	for _, n := range []int{31, 32} {
		if e := ActionBusinessRulesError(d, n5wExamples(n)); e != "" {
			t.Errorf("%d examples: %q", n, e)
		}
	}
	if e := ActionBusinessRulesError(d, n5wExamples(33)); e != "rules.examples is a list of at most 32" {
		t.Errorf("33 examples: %q", e)
	}
	bad := n5wExamples(1)
	bad["examples"].([]any)[0].(map[string]any)["caller"] = "x"
	if e := ActionBusinessRulesError(d, bad); e != "rules.examples[0].caller must be an object" {
		t.Errorf("caller as a string: %q", e)
	}
}

func TestN5wRulesListCaps(t *testing.T) {
	names := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = "p" + strconv.Itoa(i)
		}
		return out
	}
	params := func(n int) map[string]any {
		p := map[string]any{}
		for _, x := range names(n) {
			p[x.(string)] = map[string]any{"type": "string"}
		}
		return map[string]any{"verb": "pay.send", "params": p}
	}
	if e := ActionBusinessRulesError(params(64), map[string]any{"required": names(64)}); e != "" {
		t.Errorf("64 required names: %q", e)
	}
	if e := ActionBusinessRulesError(params(65), map[string]any{"required": names(65)}); e != "rules.required is a list of distinct parameter names" {
		t.Errorf("65 required names: %q", e)
	}
	doms := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = "a" + strconv.Itoa(i) + ".example.com"
		}
		return out
	}
	d := l7zRbDef()
	if e := ActionBusinessRulesError(d, map[string]any{"recipients": map[string]any{"param": "to", "domains": doms(64)}}); e != "" {
		t.Errorf("64 domains: %q", e)
	}
	if e := ActionBusinessRulesError(d, map[string]any{"recipients": map[string]any{"param": "to", "domains": doms(65)}}); e != "rules.recipients.domains is a list of lowercase domain names" {
		t.Errorf("65 domains: %q", e)
	}
}

func TestN5wResolveParamRefMessages(t *testing.T) {
	d := map[string]any{"verb": "pay.send", "params": map[string]any{
		"a": map[string]any{"type": "string", "role": "r1"},
		"b": map[string]any{"type": "string", "role": "r1"},
	}}
	_, _, err := ActionResolveParamRef(d, map[string]any{"role": "r1"}, "x")
	if err == nil || !strings.Contains(err.Error(), "x: 'pay.send' has several parameters with role r1") {
		t.Errorf("two matches: %v", err)
	}
	_, _, err = ActionResolveParamRef(d, map[string]any{"role": "zz"}, "x")
	if err == nil || !strings.Contains(err.Error(), "x: 'pay.send' has no parameter with role zz") {
		t.Errorf("no match: %v", err)
	}
}

func TestN5wMoneyUnitRefusals(t *testing.T) {
	mk := func(unit any) map[string]any {
		return map[string]any{"verb": "pay.send", "params": map[string]any{
			"amt": map[string]any{"type": "integer", "role": "money.amount", "unit": unit},
		}}
	}
	_, err := ActionMoneyOf(mk(map[string]any{"kind": "duration", "ccy": "USD", "exp": 2}))
	if err == nil || !strings.Contains(err.Error(), "declares no money unit") {
		t.Errorf("a non-money unit: %v", err)
	}
	_, err = ActionMoneyOf(mk(map[string]any{"kind": "money", "ccy": 5, "exp": 2}))
	if err == nil || err.Error() != "ccy is not an object" {
		t.Errorf("a numeric ccy: %v", err)
	}
}

func TestN5wTimeZoneGuards(t *testing.T) {
	for _, tz := range []string{"", "local", "Local", "LOCAL", "Not/AZone"} {
		if ActionKnownTimeZone(tz) {
			t.Errorf("%q is not an IANA zone", tz)
		}
		if k := ActionClockAt(0.0, tz); k != nil {
			t.Errorf("clock for %q: %v", tz, k)
		}
	}
	if !ActionKnownTimeZone("UTC") {
		t.Error("UTC is a zone")
	}
}

func TestN5wHoursTextRunNeedsEveryPair(t *testing.T) {
	h := map[string]any{"days": []any{"mon", "wed", "thu"}, "from": "09:00", "to": "17:00", "tz": "UTC"}
	if got := rbHoursText(h); got != "Mon, Wed, Thu 09:00-17:00 (UTC)" {
		t.Errorf("got %q", got)
	}
}

func TestN5wCompileTruncatesLongReasons(t *testing.T) {
	doms := make([]any, 40)
	for i := range doms {
		doms[i] = "host" + strconv.Itoa(i) + ".example.com"
	}
	out, err := ActionCompileBusinessRules(l7zRbDef(), map[string]any{"recipients": map[string]any{"param": "to", "domains": doms}})
	if err != nil {
		t.Fatal(err)
	}
	var reason string
	for _, r := range out["tighten"].([]any) {
		if m := r.(map[string]any); m["id"] == "recipients" {
			reason = m["reason"].(string)
		}
	}
	if len(reason) != 256 || !strings.HasSuffix(reason, "...") || !strings.HasPrefix(reason, "to may only name addresses at host0.example.com") {
		t.Errorf("reason (%d): %q", len(reason), reason)
	}
}

func TestN5wRulesContextDefaults(t *testing.T) {
	c := map[string]any{"verb": "pay.send", "clock_tz": "Not/AZone", "accumulators": []any{}}
	ctx := rbContext(c, map[string]any{"now": 0.0})
	if _, has := ctx["env"].(map[string]any)["clock"]; has {
		t.Error("an unknown clock zone still produced a clock")
	}
	act := func(in map[string]any) any {
		return rbContext(map[string]any{"verb": "v"}, in)["action"].(map[string]any)["resource"]
	}
	if got := act(map[string]any{}); got != "" {
		t.Errorf("absent resource: %v", got)
	}
	if got := act(map[string]any{"resource": nil}); got != "" {
		t.Errorf("null resource: %v", got)
	}
	if got := act(map[string]any{"resource": "doc/1"}); got != "doc/1" {
		t.Errorf("resource: %v", got)
	}
}

func TestN5wEvaluateReasonFallsBackToSignal(t *testing.T) {
	c := map[string]any{"verb": "pay.send", "tighten": []any{
		map[string]any{"id": "x", "when": rbAlways("pay.send"), "signal": "deny"},
	}}
	res := ActionEvaluateBusinessRules(c, map[string]any{"params": map[string]any{}})
	rs, _ := res["reasons"].([]any)
	if res["decision"] != "deny" || len(rs) != 1 || rs[0] != "x: deny" {
		t.Errorf("evaluate: %v", res)
	}
}

func TestN5wRulesReviewMessageNeedsCanonicalBody(t *testing.T) {
	b := map[string]any{"verb": "v", "def_digest": "d", "rules_digest": "r", "reviewer_kid": "k", "ts": math.NaN()}
	msg, err := ActionRulesReviewMessage(b)
	if err == nil || msg != nil || err.Error() != "the rules review body is not canonical" {
		t.Errorf("a non-finite body: %q, %v", msg, err)
	}
}
