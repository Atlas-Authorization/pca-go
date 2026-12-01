package pca

import (
	"bytes"
	"testing"
)

func m4xEnroll(id float64, pk any, pop map[string]any) []any {
	return []any{map[string]any{"identifier": jsNumber(id), "publicKey": pk, "pop": pop}}
}

func TestM4xEnrollVerificationSharesChecksEachBindingOnItsOwn(t *testing.T) {
	share, gk := l4PopBytes(5, 32), l4PopBytes(3, 32)
	pop := l4ManualPop(t, 4, share, gk)
	pk, ok := DecodeB64uStrict(pop["publicKey"].(string), 32)
	if !ok {
		t.Fatal("fixture share key must decode")
	}
	got, err := EnrollVerificationShares(m4xEnroll(4, pk, pop), gk)
	if err != nil || len(got) != 1 || got[0].Identifier != 4 || !bytes.Equal(got[0].PublicKey, pk) {
		t.Fatalf("a matching enrollment is accepted: %v %v", got, err)
	}
	const sz = "enrollVerificationShares: signer 4 verification share must be 32 bytes"
	const mm = "enrollVerificationShares: signer 4 missing or mismatched proof-of-possession (rogue key rejected)"
	cases := []struct {
		label string
		share any
		pop   map[string]any
		want  string
	}{
		{"short share", pk[:31], pop, sz},
		{"share not bytes", "text", pop, sz},
		{"another share key", l4PopBytes(9, 32), pop, mm},
		{"proof for another signer", pk, l4ManualPop(t, 5, share, gk), mm},
		{"no proof", pk, nil, mm},
	}
	for _, c := range cases {
		out, err := EnrollVerificationShares(m4xEnroll(4, c.share, c.pop), gk)
		if err == nil || out != nil || err.Error() != c.want {
			t.Errorf("%s: %v %v", c.label, out, err)
		}
	}
}

func TestM4xEquivocationGuardRefusesAMessageItCannotCanonicalise(t *testing.T) {
	g := NewEquivocationGuard()
	if err := g.Observe("s", 1, 1, make(chan int)); err == nil {
		t.Fatal("a message with no canonical form is an error")
	}
	if err := g.Observe("s", 1, 1, "m"); err != nil {
		t.Fatalf("and nothing was recorded for it: %v", err)
	}
}
