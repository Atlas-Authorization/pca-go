package pca

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Mutation kills for agent_native.go (caution, salt, rate and blast caveats, resource and scope intersection).

func l5gSignedCaution(t *testing.T, mutate func(body map[string]any)) (map[string]any, *KeyPair) {
	t.Helper()
	k, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"action_digest": "d", "caution": json.Number("0.5"), "holder": k.Public}
	if mutate != nil {
		mutate(body)
	}
	m, err := anMsg(cautionDomain, body)
	if err != nil {
		t.Fatal(err)
	}
	claim := copyMap(body)
	claim["sig"] = b64.EncodeToString(k.Sign(m))
	return claim, k
}

func TestL5gCautionErrAndVerify(t *testing.T) {
	good := map[string]any{"action_digest": "d", "holder": "h", "caution": 0.5}
	if got := anCautionErr(good); got != "" {
		t.Fatalf("good: %q", got)
	}
	for name, c := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"digest":    {func(m map[string]any) { delete(m, "action_digest") }, "action_digest required"},
		"holder":    {func(m map[string]any) { delete(m, "holder") }, "holder required"},
		"nocaution": {func(m map[string]any) { delete(m, "caution") }, "caution must be a finite number in [0,1]"},
		"string":    {func(m map[string]any) { m["caution"] = "x" }, "caution must be a finite number in [0,1]"},
		"negative":  {func(m map[string]any) { m["caution"] = -0.5 }, "caution must be a finite number in [0,1]"},
		"above":     {func(m map[string]any) { m["caution"] = 1.5 }, "caution must be a finite number in [0,1]"},
		"reason":    {func(m map[string]any) { m["reason"] = "bad reason!" }, "invalid reason"},
	} {
		c2 := copyMap(good)
		c.mutate(c2)
		if got := anCautionErr(c2); got != c.want {
			t.Fatalf("%s: %q, want %q", name, got, c.want)
		}
	}
	for _, v := range []float64{0, 1} {
		c2 := copyMap(good)
		c2["caution"] = v
		if got := anCautionErr(c2); got != "" {
			t.Fatalf("caution %v is in range: %q", v, got)
		}
	}

	claim, _ := l5gSignedCaution(t, nil)
	if !VerifyCaution(claim, nil, nil) {
		t.Fatal("a signed claim verifies")
	}
	extra, _ := l5gSignedCaution(t, func(b map[string]any) { b["extra"] = "x" })
	if VerifyCaution(extra, nil, nil) {
		t.Fatal("an unknown member is refused even when signed")
	}
	long, _ := l5gSignedCaution(t, func(b map[string]any) { b["reason"] = strings.Repeat("a", 65) })
	if VerifyCaution(long, nil, nil) {
		t.Fatal("an over-long reason is refused even when signed")
	}
	high, _ := l5gSignedCaution(t, func(b map[string]any) { b["caution"] = json.Number("2") })
	if VerifyCaution(high, nil, nil) {
		t.Fatal("caution above 1 is refused even when signed")
	}
}

func TestL5gStrongSaltShape(t *testing.T) {
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	long := strings.Repeat(alpha, 5)[:260]
	if IsStrongSalt(long) {
		t.Fatal("a salt over 256 characters is refused")
	}
	if !IsStrongSalt(strings.Repeat(alpha, 5)[:256]) {
		t.Fatal("a 256 character salt of many distinct bytes is strong")
	}
	if IsStrongSalt(5.0) || IsStrongSalt("") || IsStrongSalt(nil) {
		t.Fatal("non-strings and the empty salt are refused")
	}
}

func TestL5gRateAndBlastCaveats(t *testing.T) {
	rate := func(per any, times []any) bool {
		return AgentNativeCaveatEvaluator(map[string]any{"type": CaveatRate, "max": 5.0, "per_secs": per},
			map[string]any{"now": 100000.0, "recentActionTimes": times})
	}
	if rate(0.0, []any{}) {
		t.Fatal("a zero window is refused")
	}
	if !rate(1.0, []any{}) {
		t.Fatal("an empty history is under the cap")
	}
	old := make([]any, 0, 6)
	for i := 0; i < 6; i++ {
		old = append(old, 1.0)
	}
	if !rate(10.0, old) {
		t.Fatal("actions outside the window are not counted")
	}
}

func TestL5gInterRes(t *testing.T) {
	for _, c := range []struct {
		a, b, want string
		ok         bool
	}{
		{"ab*", "ac*", "", false},
		{"ab*", "abc*", "abc*", true},
		{"abc*", "ab*", "abc*", true},
		{"ab*", "ac", "", false},
		{"ab*", "abc", "abc", true},
		{"ac", "ab*", "", false},
		{"abc", "ab*", "abc", true},
		{"x", "y", "", false},
		{"x", "x", "x", true},
		{"*", "y", "y", true},
		{"y", "*", "y", true},
		{"re:a", "y", "", false},
	} {
		got, ok := anInterRes(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Fatalf("inter(%q,%q) = %q %v, want %q %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

func TestL5gCollapse(t *testing.T) {
	if got, ok := anCollapse([]string{"re:a", "x"}); !ok || !reflect.DeepEqual(got, []string{"x", "re:a"}) {
		t.Fatalf("a regex does not end the scan: %v %v", got, ok)
	}
	if got, ok := anCollapse([]string{"a", "b"}); ok || got != nil {
		t.Fatalf("incompatible literals: %v %v", got, ok)
	}
	if got, ok := anCollapse([]string{"*", "re:x"}); !ok || !reflect.DeepEqual(got, []string{"re:x"}) {
		t.Fatalf("a wildcard literal drops out: %v %v", got, ok)
	}
	if got, ok := anCollapse([]string{"*"}); !ok || !reflect.DeepEqual(got, []string{"*"}) {
		t.Fatalf("only a wildcard: %v %v", got, ok)
	}
}

func TestL5gScopeOfPredicate(t *testing.T) {
	for name, p := range map[string]any{
		"not an object":   "x",
		"verb list type":  map[string]any{"verb": []any{1.0}},
		"no verb":         map[string]any{"resource": "r"},
		"resource type":   map[string]any{"verb": "v", "resource": 1.0},
		"where not array": map[string]any{"verb": "v", "where": "x"},
	} {
		if s, ok := anScopeOfPredicate(p); ok {
			t.Fatalf("%s: %v", name, s)
		}
	}
	if s, ok := anScopeOfPredicate(map[string]any{"verb": []any{"b", "a"}, "resource": "r"}); !ok || !reflect.DeepEqual(s.verbs, []string{"a", "b"}) || s.resources[0] != "r" {
		t.Fatalf("a good predicate: %v %v", s, ok)
	}
}

func TestL5gIntersectScopes(t *testing.T) {
	s := func(res string) anScope { return anScope{verbs: []string{"v"}, resources: []string{res}, where: []any{}} }
	// an incompatible pair is skipped, not the rest of the row
	got := anIntersectScopes([]anScope{s("a")}, []anScope{s("b"), s("a")})
	if len(got) != 1 || got[0].resources[0] != "a" {
		t.Fatalf("incompatible pair skipped: %v", got)
	}
	// duplicate results collapse to one
	if got := anIntersectScopes([]anScope{s("a"), s("a")}, []anScope{s("a")}); len(got) != 1 {
		t.Fatalf("duplicates: %v", got)
	}
	// an unhashable where clause is a programming error
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("an unhashable scope must panic")
			}
		}()
		bad := anScope{verbs: []string{"v"}, resources: []string{"a"}, where: []any{make(chan int)}}
		anIntersectScopes([]anScope{bad}, []anScope{s("a")})
	}()
	// a malformed scope panics
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("a malformed scope must panic")
			}
		}()
		anScopeMatches(map[string]any{}, "v", "r", nil)
	}()
}

func TestL5gWellFormedLimits(t *testing.T) {
	for _, c := range []struct{ typ, key string }{{"budget_alloc", "limit"}, {CaveatMaxSpend, "usd"}} {
		if !anWellFormedCaveat(map[string]any{"type": c.typ, c.key: 0.0}, c.typ) {
			t.Fatalf("%s: a zero limit is well formed", c.typ)
		}
		if !anWellFormedCaveat(map[string]any{"type": c.typ, c.key: 5.0}, c.typ) {
			t.Fatalf("%s: a positive limit is well formed", c.typ)
		}
		if anWellFormedCaveat(map[string]any{"type": c.typ, c.key: -1.0}, c.typ) {
			t.Fatalf("%s: a negative limit is malformed", c.typ)
		}
		if anWellFormedCaveat(map[string]any{"type": c.typ, c.key: "x"}, c.typ) {
			t.Fatalf("%s: a non-number limit is malformed", c.typ)
		}
	}
}
