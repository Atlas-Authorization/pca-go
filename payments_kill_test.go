package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestPayKillReadHelpers(t *testing.T) {
	if _, err := payGet(nil, "k"); err == nil || !strings.Contains(err.Error(), "properties of null") {
		t.Errorf("null: %v", err)
	}
	if _, err := payGet(payU, "k"); err == nil || !strings.Contains(err.Error(), "properties of undefined") {
		t.Errorf("undefined: %v", err)
	}
	if !payIsU(payOpt(nil, "k")) || !payIsU(payOpt(payU, "k")) {
		t.Error("an optional read of a nullish receiver is undefined")
	}
	if h, err := payHash(payU); h != "" || err == nil {
		t.Errorf("hash of undefined: %q %v", h, err)
	}
}

func TestPayKillNumbers(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := payNum(f).(float64); !ok {
			t.Errorf("payNum(%v) must stay a float64", f)
		}
	}
	if payNum(3) != jsNumber(3) {
		t.Error("payNum(3)")
	}
}

func TestPayKillCompareStrings(t *testing.T) {
	for _, c := range []struct {
		a, b any
		want bool
	}{
		{"b", "a", true}, {"a", "a", false}, {"a", "b", false},
		{"a", jsNumber(5), false}, // not two strings: numeric, "a" is NaN
		{jsNumber(6), "5", true},
	} {
		if got := payGT(c.a, c.b); got != c.want {
			t.Errorf("payGT(%v, %v) = %v", c.a, c.b, got)
		}
	}
}

func TestPayKillSpread(t *testing.T) {
	cases := map[string][]any{
		"a\xed\xa0\x80b": {"a", "\xed\xa0\x80", "b"}, // a lone surrogate is one element and consumes three bytes
		"\xed\xa0":       {"�", "�"},       // a truncated one is not
		"\xed\xa0\x7f":   {"�", "�", "\x7f"},
	}
	for in, want := range cases {
		got, err := paySpreadList(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if got := paySpreadObj([]any{"a", "b"}); !reflect.DeepEqual(got, map[string]any{"0": "a", "1": "b"}) {
		t.Errorf("%v", got)
	}
}

func TestPayKillBuildMandateValidation(t *testing.T) {
	var base map[string]any
	baseEachOrdered(t, "ref-payments.json.gz", func(c *baseCase) {
		if c.Fn != "buildPaymentMandate" || base != nil {
			return
		}
		if o, ok := c.Out.(map[string]any); !ok || o["$throws"] != nil {
			return
		}
		base, _ = payRevive(c.Args).([]any)[0].(map[string]any)
	})
	if base == nil {
		t.Fatal("the corpus has no accepted mandate input")
	}
	with := func(k string, v any) map[string]any {
		m := paySpreadObj(base)
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	// the unmodified input, with no salt, builds
	if _, err := BuildPaymentMandate(with("goalSalt", nil)); err != nil {
		t.Fatalf("base input refused: %v", err)
	}
	for _, c := range []struct {
		name string
		in   map[string]any
		want string
	}{
		{"periodMs negative", with("periodMs", jsNumber(-1)), "periodMs must be a finite number > 0"},
		{"periodMs zero", with("periodMs", jsNumber(0)), "periodMs must be a finite number > 0"},
		{"tx count zero", with("maxTransactionsPerPeriod", jsNumber(0)), "maxTransactionsPerPeriod must be a positive integer"},
		{"tx count fraction", with("maxTransactionsPerPeriod", jsNumber(1.5)), "maxTransactionsPerPeriod must be a positive integer"},
		{"tx count negative", with("maxTransactionsPerPeriod", jsNumber(-2)), "maxTransactionsPerPeriod must be a positive integer"},
		{"goal not a string", with("goal", jsNumber(5)), "goal must be a string"},
		{"secret not bytes", with("principalSecret", "not bytes"), "principalSecret must be a 32-byte"},
		{"wrong public key", with("principalPublic", "AAAA"), "principalPublic is not the public key"},
		{"agent key missing", with("agentPublic", nil), "agentPublic must be a base64url public key"},
		{"salt empty", with("goalSalt", ""), "goalSalt must be a non-empty string"},
		{"salt not a string", with("goalSalt", jsNumber(1)), "goalSalt must be a non-empty string"},
		{"merchant empty", with("merchants", []any{""}), "merchant ids must be non-empty strings"},
		{"merchant not a string", with("merchants", []any{jsNumber(5)}), "merchant ids must be non-empty strings"},
	} {
		if _, err := BuildPaymentMandate(c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
