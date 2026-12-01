package pca

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

// intentx_frames.go ixStateDigest: a value with no canonical form is refused, never digested as empty.
func TestIxStateDigestRefusesUncanonicalizable(t *testing.T) {
	defer func() {
		r := recover()
		th, ok := r.(ixThrow)
		if !ok || th.msg != "state value is not canonicalizable" {
			t.Fatalf("recovered %v", r)
		}
	}()
	ixStateDigest(math.NaN())
	t.Fatal("expected a panic")
}

// intentx_frames.go ixNest: an entry without a value is skipped and the walk goes on to the others.
func TestIxNestSkipsValueless(t *testing.T) {
	s := map[string]any{"z.last": map[string]any{"value": float64(7)}}
	for i := 0; i < 200; i++ {
		s[fmt.Sprintf("a%d", i)] = map[string]any{"digest": "d"}
	}
	got := ixNest(s)
	want := map[string]any{"z": map[string]any{"last": float64(7)}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
