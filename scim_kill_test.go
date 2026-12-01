package pca

import (
	"math"
	"strings"
	"testing"
)

func TestScimKillISOString(t *testing.T) {
	cases := map[float64]string{
		0: "1970-01-01T00:00:00.000Z", -1: "1969-12-31T23:59:59.999Z", 1700000000123: "2023-11-14T22:13:20.123Z", 1.9: "1970-01-01T00:00:00.001Z",
		-62167219200000: "0000-01-01T00:00:00.000Z", -62198841600000: "-000001-01-01T00:00:00.000Z",
		253402300799999: "9999-12-31T23:59:59.999Z", 253402300800000: "+010000-01-01T00:00:00.000Z",
		8.64e15: "+275760-09-13T00:00:00.000Z", -8.64e15: "-271821-04-20T00:00:00.000Z",
	}
	for ms, want := range cases {
		if got, err := jsISOString(ms); err != nil || got != want {
			t.Fatalf("jsISOString(%v)=%q,%v want %q", ms, got, err, want)
		}
	}
	for _, ms := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 8.64e15 + 2, -8.64e15 - 2} {
		if got, err := jsISOString(ms); err == nil || err.Error() != "Invalid time value" || got != "" {
			t.Fatalf("jsISOString(%v)=%q,%v", ms, got, err)
		}
	}
}

func TestScimKillFilter(t *testing.T) {
	ok := []struct {
		in    string
		attr  string
		value any
	}{
		{`userName eq "bob"`, "userName", "bob"}, {`  userName   EQ   "bob"  `, "userName", "bob"}, {`displayName eq ""`, "displayName", ""},
		{`active eq true`, "active", true}, {`active eq FALSE`, "active", false}, {`active Eq True`, "active", true},
		{`externalId eq "a\"b\\c"`, "externalId", `a"b\c`}, {`id eq "x y"`, "id", "x y"}, {`owner eq "o"`, "owner", "o"},
	}
	for _, c := range ok {
		f, err := ParseScimFilter(c.in)
		if err != nil || f["attr"] != c.attr || f["value"] != c.value {
			t.Fatalf("%q: %v %v", c.in, f, err)
		}
	}
	bad := []struct {
		in   any
		want string
	}{
		{5.0, "filter must be a string"}, {nil, "filter must be a string"},
		{`userName co "x"`, "unsupported filter"}, {`userName eq bob`, "unsupported filter"}, {`userName eq "bob" and x`, "unsupported filter"}, {``, "unsupported filter"},
		{`nope eq "x"`, "filter attribute not supported: nope"}, {`emails eq "x"`, "filter attribute not supported: emails"},
	}
	for _, c := range bad {
		if _, err := ParseScimFilter(c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: %v want %q", c.in, err, c.want)
		}
	}
	a := map[string]any{"displayName": "bob", "active": true, "id": "7"}
	match := func(attr string, v any) bool { return scimMatches(a, map[string]any{"attr": attr, "value": v}) }
	if !match("userName", "bob") || match("userName", "alice") || !match("displayName", "bob") || !match("active", true) || match("active", false) ||
		!match("id", "7") || match("externalId", "x") || match("externalId", "") {
		t.Fatal("scimMatches")
	}
}
