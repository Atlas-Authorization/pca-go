package pca

import (
	"strings"
	"testing"
)

func TestP7xAdStringifySortedOrdersUnsortedKeys(t *testing.T) {
	old := adMapKeys
	defer func() { adMapKeys = old }()
	adMapKeys = func(map[string]any) []string { return []string{"10", "b", "2", "a"} }
	n := func(f float64) any { return jsNumber(f) }
	var sb strings.Builder
	m := map[string]any{"b": n(1), "10": n(2), "2": n(3), "a": n(4)}
	if err := adStringifySorted(&sb, m); err != nil {
		t.Fatal(err)
	}
	if got := sb.String(); got != `{"2":3,"10":2,"a":4,"b":1}` {
		t.Errorf("index keys ascending by number, then the others sorted: %s", got)
	}
}
