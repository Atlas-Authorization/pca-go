package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP7xPolicySimNz(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{
		{2.5, 2.5}, {1e-9, 1e-9}, {0, 0}, {-1, 0}, {math.NaN(), 0}, {math.Inf(1), 0}, {math.Inf(-1), 0},
	} {
		if got := policySimNz(c.in); got != c.want {
			t.Errorf("policySimNz(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestP7xPolicySimKeysOrder(t *testing.T) {
	m := map[string]string{"b": "", "a": "", "10": "", "2": "", "1": "", "z": ""}
	want := []string{"1", "2", "10", "a", "b", "z"}
	if got := policySimKeys(m); !reflect.DeepEqual(got, want) {
		t.Fatalf("array-index keys ascend numerically, then the rest sorted: %v", got)
	}
}
