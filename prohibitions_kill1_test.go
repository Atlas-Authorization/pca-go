package pca

import "testing"

// A non-string principal pin never equals any constitution's principal, not even an empty one.
func TestP2xSafetyEvidenceNonStringPrincipalPinNeverMatchesEmpty(t *testing.T) {
	f := goAFx(t)
	pseed := make([]byte, 32)
	pseed[0] = 33
	pkp, _ := KeyPairFromSeed(pseed)
	c := goAJ(`{"version":1,"principal":"` + pkp.Public + `","invariants":[{"id":"n","kind":"never","when":{"verb":"zzz"}}]}`)
	sc, err := SignConstitution(c, pseed)
	if err != nil {
		t.Fatal(err)
	}
	signed := f.sign(t, ProveSafety(f.act, sc, f.st))
	ad, _ := HashCanonical(f.act)
	sd, _ := StateDigest(f.st)
	emptyP := goAMut(sc, func(x map[string]any) { x["principal"] = "" })
	exp := map[string]any{"signer": f.kp.Public, "actionDigest": ad, "constitution": emptyP, "stateDigest": sd, "principal": 5}
	r := VerifySignedSafetyEvidence(signed, exp)
	if r["ok"] != false || r["reason"] != "constitution not authentic: principal mismatch" {
		t.Fatalf("got %v", r)
	}
}

// pCopyGeneric copies arrays deeply: editing the copy leaves the source alone.
func TestP2xCopyGenericArraysAreIndependent(t *testing.T) {
	src := []any{"a", map[string]any{"k": []any{"x"}}}
	cp := pCopyGeneric(src).([]any)
	cp[0] = "b"
	cp[1].(map[string]any)["k"].([]any)[0] = "y"
	if src[0] != "a" || src[1].(map[string]any)["k"].([]any)[0] != "x" {
		t.Fatalf("source changed: %v", src)
	}
}
