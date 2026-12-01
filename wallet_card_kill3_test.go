package pca

import (
	"errors"
	"strings"
	"testing"
)

// The named-value echo of the action's own value is cleaned to 64 characters.
func TestM5xWalletCatFactClipsActionValueAt64(t *testing.T) {
	s := strings.Repeat("a", 70)
	d := &WalletDim{Kind: "cat", Path: "c", Values: []WalletOmegaValue{{"exact", s}}}
	got, err := walletCatFact(d, []int{0}, s)
	if err != nil {
		t.Fatal(err)
	}
	clean, err := WalletCleanText(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	if want := "\"" + clean + "\" (this action: \"" + clean + "\")"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if c65, _ := WalletCleanText(s, 65); c65 == clean {
		t.Fatal("precondition: the 64 and 65 character cleanings differ")
	}
}

func TestM5xWalletExpectedTypedLast4ShortValue(t *testing.T) {
	card := map[string]any{"typed": map[string]any{"path": "p", "mode": "last4"}}
	s, ok, err := WalletExpectedTyped(card, map[string]any{"values": map[string]any{"p": "ab"}})
	if s != "" || ok || err != nil {
		t.Fatalf("%q %v %v", s, ok, err)
	}
}

func TestM5xWalletRenderCardWithoutFrictionHasNoAnswers(t *testing.T) {
	c := n8xCard(t, n8xInput("https://shop.example", "Shop"))
	if v, has := c["answers"]; has {
		t.Fatalf("a card with no friction carries no answers: %v", v)
	}
}

func TestM5xWalletPlanLiftErrorIsReturned(t *testing.T) {
	half := func() float64 { return 0.5 }
	boom := errors.New("lift failed")
	in := WalletPlanInput{Omega: n8xPlanOm(), View: n8xView(half), Candidates: []any{n8xCand("a")}, EtaPos: 0.1, EtaNeg: 0.1,
		Lift: func(any) (any, error) { return nil, boom }}
	res, err := WalletPlanClarification(in)
	if !errors.Is(err, boom) || res != nil {
		t.Fatalf("%v %v", res, err)
	}
}
