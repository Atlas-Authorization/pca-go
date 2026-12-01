package pca

import "testing"

func TestM5xAp2CnfJwkRefusals(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"no cnf":      {},
		"cnf no jwk":  {"cnf": map[string]any{}},
		"jwk a string": {"cnf": map[string]any{"jwk": "x"}},
	} {
		_, err := ap2CnfJwk(m, "L")
		if err == nil || err.Error() != "L: no cnf.jwk to delegate to" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
