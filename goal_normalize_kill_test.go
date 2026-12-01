package pca

import (
	"strings"
	"testing"
)

func TestGoalNormalizeKillJq(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", `"plain"`},
		{"a\"b\\c", `"a\"b\\c"`},
		{"\b\f\n\r\t", `"\b\f\n\r\t"`},
		{"\x01\x0f\x10\x1f", `"\u0001\u000f\u0010\u001f"`},
		{" ~\x7f", "\" ~\x7f\""},
		{"\U0001F600", "\"\U0001F600\""},
		{"\xed\xa0\xbd", `"\ud83d"`},
		{"\xed\xbf\xbf", `"\udfff"`},
		{"\xed\xb0\x80", `"\udc00"`},
		{"\xed\xa0\x80", `"\ud800"`},
		{"\xed\xaf\xbf", `"\udbff"`},
		{"\xed\xa0\xbdA", `"\ud83dA"`},
		{"\xed\xa0\xbd\xed\xa0\xbd", `"\ud83d\ud83d"`},
		{"\xed\xb0\x80\xed\xb0\x80", `"\udc00\udc00"`},
		{"\xed\xa0\x80\xed\xb0\x80", "\"\U00010000\""},
		{"\xed\xaf\xbf\xed\xbf\xbf", "\"\U0010FFFF\""},
		{"\xed\xa0\xbd\xed\xb8\x80", "\"\U0001F600\""},
		{"퟿", "\"퟿\""},
		{"", `""`},
	}
	for _, c := range cases {
		if got := goalJq(c.in); got != c.want {
			t.Fatalf("%q: %q want %q", c.in, got, c.want)
		}
	}
}

func TestGoalNormalizeKillStable(t *testing.T) {
	if got := goalStable([]any{1.0, anlUndef, "a"}); got != `[1,,"a"]` {
		t.Fatalf("%q", got)
	}
	want := `{"a":[],"b":1,"` + "\U0001F600" + `":true,"` + "\uFFFF" + `":false}`
	if got := goalStable(map[string]any{"b": 1.0, "a": []any{}, "u": anlUndef, "\U0001F600": true, "\uFFFF": false}); got != want {
		t.Fatalf("%q", got)
	}
	if goalStable(map[string]any{}) != "{}" || goalStable([]any{}) != "[]" || goalStable(nil) != "null" {
		t.Fatal("empties")
	}
	if !strings.Contains(goalStable(map[string]any{"k": "\xed\xa0\xbd"}), `"\ud83d"`) {
		t.Fatal("lone surrogate member")
	}
}

func TestGoalNormalizeKillSortedUnique(t *testing.T) {
	got := goalNormalizeSortedUnique([]any{"b", "a", "b", "10", "9", "a"})
	if len(got) != 4 || got[0] != "10" || got[1] != "9" || got[2] != "a" || got[3] != "b" {
		t.Fatalf("%v", got)
	}
	if len(goalNormalizeSortedUnique([]any{})) != 0 {
		t.Fatal("empty")
	}
	// numbers are ordered by their string form, equal strings of different type stay distinct
	got = goalNormalizeSortedUnique([]any{"1", 1.0, "1"})
	if len(got) != 2 || got[0] != "1" || got[1] != 1.0 {
		t.Fatalf("%v", got)
	}
	for _, bad := range []any{"abc", nil, []any{map[string]any{}}, []any{[]any{}}} {
		if _, err := anlTry(func() any { return goalNormalizeSortedUnique(bad) }); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	// the duplicate scan stops at the first match: a long run of equal members stays one
	many := make([]any, 50)
	for i := range many {
		many[i] = "x"
	}
	if got := goalNormalizeSortedUnique(many); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestGoalNormalizeKillSortBy(t *testing.T) {
	in := []any{map[string]any{"gid": "b", "n": 1.0}, map[string]any{"gid": "a", "n": 2.0}, map[string]any{"gid": "b", "n": 3.0}, map[string]any{"gid": "\U0001F600"}, map[string]any{"gid": "￿"}}
	out := goalNormalizeSortBy(in, "gid")
	var ids []string
	for _, x := range out {
		ids = append(ids, x.(map[string]any)["gid"].(string))
	}
	if strings.Join(ids, ",") != "a,b,b,\U0001F600,￿" {
		t.Fatalf("%q", ids)
	}
	if out[1].(map[string]any)["n"] != 1.0 || out[2].(map[string]any)["n"] != 3.0 {
		t.Fatal("not stable")
	}
	if in[0].(map[string]any)["gid"] != "b" {
		t.Fatal("the input is not reordered")
	}
}
