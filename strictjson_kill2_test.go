package pca

import (
	"reflect"
	"testing"
)

// A repeated member keeps its first text position, so the recorded key order lists each key once.
func TestKill2LastWinsKeepsFirstPositionOrder(t *testing.T) {
	v, err := ParseJSONLastWins([]byte(`{"b":1,"a":2,"b":3}`))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("not an object: %T", v)
	}
	if got := jsKeys(m); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("key order %v, want [b a]", got)
	}
}
