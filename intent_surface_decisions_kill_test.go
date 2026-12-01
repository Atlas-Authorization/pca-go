package pca

import "testing"

func TestKillReceiptHolderMinKeySetVersionFloor(t *testing.T) {
	doc := killDoc(t, "killAcc.json.gz")
	cases, _ := doc["cases"].([]any)
	var in map[string]any
	for _, cv := range cases {
		c := vecObj(cv)
		if vecStr(c, "name") == "holder/valid" {
			in = vecObj(normalizeJSONOrdered(c["in"]))
		}
	}
	if in == nil {
		t.Fatal("holder/valid case missing")
	}
	sets, _ := in["keySets"].([]any)
	run := func(floor *float64) bool {
		return VerifyReceiptAgainstHolder(vecObj(in["r"]), vecObj(in["holder"]), sets, jsF(in["now"]), ReceiptFreshness{MinKeySetVersion: floor})
	}
	f := func(v float64) *float64 { return &v }
	if !run(nil) {
		t.Fatal("the valid case must verify without a floor")
	}
	if !run(f(0)) || !run(f(1)) {
		t.Fatal("a floor at or below the set's version (1) must verify")
	}
	if run(f(2)) {
		t.Fatal("a floor above the set's version must drop the set")
	}
	if run(f(-1)) {
		t.Fatal("a negative floor is invalid and must refuse")
	}
}
