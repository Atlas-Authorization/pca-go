package pca

import (
	"math"
	"strings"
	"testing"
)

func TestM5xAp2ParseObjectNesting(t *testing.T) {
	deep := func(n int) string { return strings.Repeat(`{"a":`, n-1) + "{}" + strings.Repeat("}", n-1) }
	if _, _, _, err := ap2ParseText(deep(65537)); err != nil {
		t.Fatalf("the deepest accepted object nesting: %v", err)
	}
	if msg := l5gParseErr(t, deep(65538)); msg != "JSON nesting too deep" {
		t.Fatalf("one deeper: %s", msg)
	}
}

// A malformed key is an error even when the failing escape leaves the cursor on the colon.
func TestM5xAp2ParseBadKeyEscapeBeforeColon(t *testing.T) {
	if _, _, _, err := ap2ParseText(`{"\:1}`); err == nil {
		t.Fatal("a key with a bad escape must not parse")
	}
}

func TestM5xAp2ParseLoneLowSurrogateMax(t *testing.T) {
	v, _, _, err := ap2ParseText(`"\udfff"`)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := v.(string); s != "\xed\xbf\xbf" {
		t.Fatalf("got %q", v)
	}
}

func TestM5xAp2StringifyNaNIsNull(t *testing.T) {
	if s, err := ap2Stringify(math.NaN()); err != nil || s != "null" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestM5xAp2NOfUndefinedIsNaN(t *testing.T) {
	if !math.IsNaN(ap2N(ap2U)) {
		t.Fatal("Number(undefined) is NaN")
	}
}
