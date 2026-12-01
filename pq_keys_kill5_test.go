package pca

import "testing"

func TestP2xPqSuiteKeyOf(t *testing.T) {
	if PqSuiteKeyOf(nil) != nil {
		t.Fatal("nil options have no pq key")
	}
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", fill(32, 6))
	if err != nil {
		t.Fatal(err)
	}
	if got := PqSuiteKeyOf(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}); got != pq {
		t.Fatalf("got %v", got)
	}
	if PqSuiteKeyOf(&SuiteOpts{Alg: "ed25519"}) != nil {
		t.Fatal("options without a key pair")
	}
}

func TestP2xCompositeSignReportsMalformedMlDsaKey(t *testing.T) {
	ed, _ := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 5)))
	sig, err := CompositeSign(ed.Seed(), fill(10, 1), []byte("m"), nil)
	if err == nil || err.Error() != "mlDsa65Sign: malformed secret key" || sig != nil {
		t.Fatalf("%x %v", sig, err)
	}
}
