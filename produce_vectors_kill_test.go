package pca

import (
	"strings"
	"testing"
)

func TestProduceVectorUnknownPqFamilyIsUnsupportedSuite(t *testing.T) {
	args := map[string]any{"alg": "x", "pq": "k", "body": map[string]any{}}
	_, err := ProduceVector("sign_read_grant", args, map[string]any{}, map[string]any{"k": map[string]any{"family": "bogus", "seed": ""}})
	if err == nil || err.Error() != "produce: "+UnsupportedSuite+": bogus" {
		t.Fatalf("err = %v", err)
	}
}

// An FN-DSA family in pq_keygen goes to the FN-DSA path (never reported as an unsupported suite).
func TestProduceVectorPqKeygenFnDsaFamily(t *testing.T) {
	for variant := range fnDsaVariantPk {
		_, err := ProduceVector("pq_keygen", map[string]any{"family": variant, "seed": ""}, nil, nil)
		if err == nil || strings.Contains(err.Error(), UnsupportedSuite) {
			t.Fatalf("%s: err = %v", variant, err)
		}
	}
}

// A refusal comes back as an error whatever the signing code does with the empty key.
func TestProduceVectorUnknownSignerIsRefused(t *testing.T) {
	_, err := ProduceVector("sign_read_grant", map[string]any{"signer": "nokey", "body": map[string]any{}}, map[string]any{}, nil)
	if err == nil || err.Error() != `produce: no Ed25519 key "nokey"` {
		t.Fatalf("err = %v", err)
	}
}
