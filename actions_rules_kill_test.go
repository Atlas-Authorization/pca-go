package pca

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func l7zRbDef() map[string]any {
	return map[string]any{"verb": "pay.send", "params": map[string]any{
		"amt": map[string]any{"type": "integer", "role": "money.amount", "unit": map[string]any{"kind": "money", "ccy": "USD", "exp": 2}},
		"to":  map[string]any{"type": "string"},
	}}
}

func TestL7zRbRunAndErr(t *testing.T) {
	msg, isBad, failed := rbRun(func() { rbBad("nope") })
	if msg != "nope" || !isBad || !failed {
		t.Errorf("bad: %q %v %v", msg, isBad, failed)
	}
	msg, isBad, failed = rbRun(func() { panic("plain") })
	if msg != "plain" || isBad || !failed {
		t.Errorf("other panic: %q %v %v", msg, isBad, failed)
	}
	msg, isBad, failed = rbRun(func() {})
	if msg != "" || isBad || failed {
		t.Errorf("no panic: %q %v %v", msg, isBad, failed)
	}
	var ce *CodedError
	if err := rbErr("m", true); !errors.As(err, &ce) || ce.Code != "bad_rules" {
		t.Errorf("bad_rules: %v", err)
	}
	ce = nil
	if err := rbErr("m", false); err == nil || errors.As(err, &ce) || err.Error() != "m" {
		t.Errorf("plain: %v", err)
	}
}

func TestL7zRbTruthy(t *testing.T) {
	yes := []any{1.0, -2.5, "a", true, map[string]any{}, []any{}}
	no := []any{0.0, math.NaN(), "", false, nil}
	for _, v := range yes {
		if !rbTruthy(v) {
			t.Errorf("rbTruthy(%#v) = false", v)
		}
	}
	for _, v := range no {
		if rbTruthy(v) {
			t.Errorf("rbTruthy(%#v) = true", v)
		}
	}
}

func TestL7zRbParamsRequiresObject(t *testing.T) {
	msg, _, failed := rbRun(func() { rbParams(map[string]any{"verb": "v"}) })
	if !failed || msg != "params is not an object" {
		t.Errorf("missing params: %q %v", msg, failed)
	}
	if p := rbParams(map[string]any{"params": map[string]any{"a": 1}}); len(p) != 1 {
		t.Errorf("params: %v", p)
	}
}

func TestL7zRbResolveNeedsAnObject(t *testing.T) {
	msg, isBad, failed := rbRun(func() { rbResolve(l7zRbDef(), "x", "at") })
	if !failed || !isBad || msg != "at: name a parameter ({param} or {role})" {
		t.Errorf("got %q %v %v", msg, isBad, failed)
	}
}

func TestL7zActionMinorUnitsNegativeZero(t *testing.T) {
	if _, err := ActionMinorUnits(math.Copysign(0, -1), 2, "at"); err == nil {
		t.Error("negative zero accepted")
	}
	if n, err := ActionMinorUnits(0.0, 2, "at"); err != nil || n != 0 {
		t.Errorf("zero: %d %v", n, err)
	}
	if n, err := ActionMinorUnits("5", 0, "at"); err != nil || n != 5 {
		t.Errorf("whole decimal at exp 0: %d %v", n, err)
	}
}

func TestL7zRbParseUTCMatchesCalendar(t *testing.T) {
	type c struct{ y, mo, d, h, mi, s int }
	cases := []c{
		{2026, 1, 7, 15, 0, 0}, {1970, 1, 1, 0, 0, 0}, {1969, 12, 31, 23, 59, 59}, {2000, 2, 29, 12, 34, 56},
		{2024, 3, 1, 0, 0, 0}, {2024, 2, 29, 23, 59, 59}, {1900, 3, 1, 0, 0, 0}, {0, 1, 15, 0, 0, 0}, {0, 3, 1, 0, 0, 0},
		{400, 2, 29, 1, 2, 3}, {1600, 12, 31, 24, 0, 0}, {2100, 3, 1, 6, 7, 8}, {9999, 12, 31, 23, 59, 59},
		{2023, 2, 31, 0, 0, 0}, {2023, 4, 31, 0, 0, 0}, {1, 1, 1, 0, 0, 0}, {2026, 12, 1, 10, 11, 12}, {2026, 6, 15, 24, 0, 0},
	}
	for _, k := range cases {
		s := fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", k.y, k.mo, k.d, k.h, k.mi, k.s)
		want := float64(time.Date(k.y, time.Month(k.mo), k.d, k.h, k.mi, k.s, 0, time.UTC).UnixMilli())
		got, ok := rbParseUTC(s)
		if !ok || got != want {
			t.Errorf("rbParseUTC(%s) = %v %v, want %v", s, got, ok, want)
		}
	}
	for _, s := range []string{
		"2026-00-10T00:00:00Z", "2026-13-10T00:00:00Z", "2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z",
		"2026-01-10T25:00:00Z", "2026-01-10T24:01:00Z", "2026-01-10T24:00:01Z", "2026-01-10T23:60:00Z", "2026-01-10T23:59:60Z",
		"2026-01-10 00:00:00Z", "nonsense", "",
	} {
		if v, ok := rbParseUTC(s); ok {
			t.Errorf("rbParseUTC(%q) accepted: %v", s, v)
		}
	}
	if _, ok := rbParseUTC(42); ok {
		t.Error("a number is not a time")
	}
}

func TestL7zRulesRateLimits(t *testing.T) {
	d := map[string]any{"verb": "pay.send", "params": map[string]any{}}
	rate := func(n int, max int) map[string]any {
		l := []any{}
		for i := 0; i < n; i++ {
			l = append(l, map[string]any{"max": max, "per": "hour"})
		}
		return map[string]any{"rate": l}
	}
	if e := ActionBusinessRulesError(d, rate(4, 10)); e != "" {
		t.Errorf("four limits: %q", e)
	}
	if e := ActionBusinessRulesError(d, rate(5, 10)); e != "rules.rate is a list of 1..4 limits" {
		t.Errorf("five limits: %q", e)
	}
	if e := ActionBusinessRulesError(d, rate(1, 1000000)); e != "" {
		t.Errorf("max 1000000: %q", e)
	}
	for _, bad := range []int{0, 1000001} {
		if e := ActionBusinessRulesError(d, rate(1, bad)); e != "rules.rate[0].max is 1..1000000" {
			t.Errorf("max %d: %q", bad, e)
		}
	}
}

func TestL7zRulesRecipientsLimits(t *testing.T) {
	d := l7zRbDef()
	longDomain := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 61)}, ".")
	if len(longDomain) != 253 {
		t.Fatalf("fixture length %d", len(longDomain))
	}
	ok := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{longDomain}}}
	if e := ActionBusinessRulesError(d, ok); e != "" {
		t.Errorf("253-character domain: %q", e)
	}
	tooLong := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{longDomain + "a"}}}
	if e := ActionBusinessRulesError(d, tooLong); e != "rules.recipients.domains is a list of lowercase domain names" {
		t.Errorf("254-character domain: %q", e)
	}
	notList := map[string]any{"recipients": map[string]any{"param": "to", "domains": "example.com"}}
	if e := ActionBusinessRulesError(d, notList); e != "rules.recipients.domains is a list of lowercase domain names" {
		t.Errorf("domains as a string: %q", e)
	}

	// a list parameter's max_items must be a real count: negative zero is refused
	dl := map[string]any{"verb": "pay.send", "params": map[string]any{"to": map[string]any{"type": "array", "items": "string", "max_items": math.Copysign(0, -1)}}}
	rules := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{"example.com"}}}
	if e := ActionBusinessRulesError(dl, rules); !strings.Contains(e, "needs max_items") {
		t.Errorf("max_items -0: %q", e)
	}
	dl["params"].(map[string]any)["to"].(map[string]any)["max_items"] = 3
	if e := ActionBusinessRulesError(dl, rules); e != "" {
		t.Errorf("max_items 3: %q", e)
	}
}

func TestL7zRulesRequiredAndExamplesShape(t *testing.T) {
	d := l7zRbDef()
	rq := map[string]any{"required": []any{"nope"}}
	if e := ActionBusinessRulesError(d, rq); e != "rules.required: 'pay.send' has no parameter 'nope'" {
		t.Errorf("required: %q", e)
	}
	if e := ActionBusinessRulesError(d, map[string]any{"required": []any{"to"}}); e != "" {
		t.Errorf("required known: %q", e)
	}
	ex := map[string]any{"required": []any{"to"}, "examples": "x"}
	if e := ActionBusinessRulesError(d, ex); e != "rules.examples is a list of at most 32" {
		t.Errorf("examples: %q", e)
	}
}

func TestL7zRbRuleID(t *testing.T) {
	if got := rbRuleID("Amount-Max_USD"); got != "amount_max_usd" {
		t.Errorf("got %q", got)
	}
	if got := rbRuleID("az09_`{/:@[é"); got != "az09_"+strings.Repeat("_", 7) {
		t.Errorf("got %q", got)
	}
	if got := rbRuleID(strings.Repeat("a", 70)); got != strings.Repeat("a", 64) {
		t.Errorf("long: %q", got)
	}
	if got := rbRuleID(strings.Repeat("b", 64)); got != strings.Repeat("b", 64) {
		t.Errorf("exact: %q", got)
	}
}

func TestL7zActionFormatMoney(t *testing.T) {
	cases := []struct {
		minor int64
		ccy   string
		exp   int
		want  string
	}{
		{12345, "USD", 2, "123.45 USD"}, {5, "USD", 2, "0.05 USD"}, {0, "USD", 2, "0.00 USD"}, {5, "JPY", 0, "5 JPY"}, {100, "USD", 2, "1.00 USD"},
	}
	for _, c := range cases {
		if got := ActionFormatMoney(c.minor, c.ccy, c.exp); got != c.want {
			t.Errorf("ActionFormatMoney(%d,%s,%d) = %q, want %q", c.minor, c.ccy, c.exp, got, c.want)
		}
	}
}

func TestL7zRbHoursText(t *testing.T) {
	mk := func(days ...string) map[string]any {
		l := []any{}
		for _, d := range days {
			l = append(l, d)
		}
		return map[string]any{"days": l, "from": "09:00", "to": "17:00", "tz": "UTC"}
	}
	cases := []struct {
		days []string
		want string
	}{
		{[]string{"mon", "tue", "wed"}, "Mon-Wed 09:00-17:00 (UTC)"},
		{[]string{"wed", "mon", "tue"}, "Mon-Wed 09:00-17:00 (UTC)"},
		{[]string{"mon", "wed", "fri"}, "Mon, Wed, Fri 09:00-17:00 (UTC)"},
		{[]string{"mon", "tue", "thu"}, "Mon, Tue, Thu 09:00-17:00 (UTC)"},
		{[]string{"mon", "tue"}, "Mon, Tue 09:00-17:00 (UTC)"},
		{[]string{"mon"}, "Mon 09:00-17:00 (UTC)"},
	}
	for _, c := range cases {
		if got := rbHoursText(mk(c.days...)); got != c.want {
			t.Errorf("%v: got %q, want %q", c.days, got, c.want)
		}
	}
}

func TestL7zRbMinsJSAndWeek(t *testing.T) {
	if got := rbMinsJS("09:30"); got != 570 {
		t.Errorf("09:30 = %v", got)
	}
	if got := rbMinsJS("24:00"); got != 1440 {
		t.Errorf("24:00 = %v", got)
	}

	day := func(d string, from, to string) map[int]bool {
		return rbMinutesOfWeek(map[string]any{"days": []any{d}, "from": from, "to": to})
	}
	s := day("mon", "09:00", "10:00")
	if len(s) != 60 || !s[1440+540] || !s[1440+599] || s[1440+600] || s[1440+539] {
		t.Errorf("same-day window: %d entries", len(s))
	}
	// overnight from Saturday wraps into Sunday
	o := day("sat", "22:00", "06:00")
	if len(o) != 480 || !o[8640+1320] || !o[8640+1439] || !o[0] || !o[359] || o[360] || o[8640+1319] {
		t.Errorf("overnight sat: %d entries", len(o))
	}
	// overnight from Monday wraps into Tuesday
	m := day("mon", "22:00", "06:00")
	if len(m) != 480 || !m[1440+1439] || !m[2880] || !m[2880+359] || m[2880+360] {
		t.Errorf("overnight mon: %d entries", len(m))
	}
	if e := day("mon", "09:00", "09:00"); len(e) != 0 {
		t.Errorf("empty window: %d entries", len(e))
	}
}

func TestL7zCompileKeepsMoneyOutOfMoneyFreeRules(t *testing.T) {
	d := map[string]any{"verb": "notes.add", "params": map[string]any{"text": map[string]any{"type": "string"}}}
	for _, rules := range []map[string]any{
		{"rate": []any{map[string]any{"max": 5, "per": "hour"}}},
		{"approval": map[string]any{"always": true}},
	} {
		out, err := ActionCompileBusinessRules(d, rules)
		if err != nil || out == nil {
			t.Errorf("%v: %v", rules, err)
		}
	}
}

func TestL7zCompileAmountCeiling(t *testing.T) {
	rules := map[string]any{"amount": map[string]any{"max": map[string]any{"USD": "10.50"}}}
	out, err := ActionCompileBusinessRules(l7zRbDef(), rules)
	if err != nil {
		t.Fatal(err)
	}
	tighten, _ := out["tighten"].([]any)
	if len(tighten) != 1 {
		t.Fatalf("tighten: %v", tighten)
	}
	r, _ := tighten[0].(map[string]any)
	if r["id"] != "amount_max_usd" || r["signal"] != "deny" || r["reason"] != "the amount is above the 10.50 USD ceiling" {
		t.Errorf("rule: %v", r)
	}
}

func TestL7zDiffNeedsMoneyExponent(t *testing.T) {
	rules := map[string]any{"amount": map[string]any{"max": map[string]any{"USD": "1.50"}}}
	res, err := ActionDiffBusinessRules(l7zRbDef(), rules, rules)
	if err != nil || res == nil {
		t.Fatalf("equal blocks: %v %v", res, err)
	}
}
