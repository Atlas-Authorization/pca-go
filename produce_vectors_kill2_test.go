package pca

import (
	"strings"
	"testing"
)

// An FN-DSA family under a signing key goes to the FN-DSA path, never to the unsupported-suite refusal.
func TestN7xProduceVectorFnDsaSigningKeyIsNotAnUnsupportedSuite(t *testing.T) {
	for variant := range fnDsaVariantPk {
		args := map[string]any{"alg": "x", "pq": "k", "body": map[string]any{}}
		_, err := ProduceVector("sign_read_grant", args, map[string]any{}, map[string]any{"k": map[string]any{"family": variant, "seed": ""}})
		if err == nil || strings.Contains(err.Error(), UnsupportedSuite) {
			t.Fatalf("%s: err = %v", variant, err)
		}
	}
}
