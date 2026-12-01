package pca

import "testing"

func n1xCompact(header string) string {
	e := func(x string) string { return b64.EncodeToString([]byte(x)) }
	return e(header) + "." + e("p") + "." + e("s")
}

// jose.go AssertCanonicalCompactJWS: parts 0 means three segments; a non-string token and a header that is not JSON are refused.
func TestN1xCanonicalJWSGateBasics(t *testing.T) {
	if j, err := AssertCanonicalCompactJWS(n1xCompact(`{"alg":"x"}`), 0, 0, false); err != nil || j == nil || len(j.Segments) != 3 {
		t.Fatalf("default parts: %v %v", j, err)
	}
	if j, err := AssertCanonicalCompactJWS(5, 0, 0, false); err == nil || j != nil || err.Error() != "non-canonical compact JWS: not-a-string" {
		t.Fatalf("non-string: %v %v", j, err)
	}
	if j, err := AssertCanonicalCompactJWS(n1xCompact("not json"), 0, 0, false); err == nil || j != nil {
		t.Fatalf("header not JSON: %v %v", j, err)
	}
}
