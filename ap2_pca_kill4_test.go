package pca

import (
	"strings"
	"testing"
)

func killBindInput(m *killMandate) Ap2PcaPaymentBindingInput {
	now := m.Now
	return Ap2PcaPaymentBindingInput{Mandate: m.Mandate, Open: m.OpenToken, AgentJwk: m.Open["cnf"].(map[string]any)["jwk"], AgentSecret: m.Agent.Seed(),
		Audience: killFixAud, Counter: 1, TransactionID: "tx-1", Payee: m.Closed["payee"].(map[string]any),
		Amount: m.Closed["payment_amount"].(map[string]any), InstrumentID: "inst-1", Now: &now}
}

const killLoneSurrogate = "\xed\xa0\x80"

func TestKill4Ap2BindingRefusals(t *testing.T) {
	m := killFixClosedMandate(t)
	if _, err := Ap2BuildPcaPaymentBinding(killBindInput(m)); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	// the plan node digests the charge params (category included); the nonce facts do not carry the category
	in := killBindInput(m)
	cat := killLoneSurrogate
	in.Category = &cat
	if _, err := Ap2BuildPcaPaymentBinding(in); err == nil || !strings.Contains(err.Error(), "lone surrogate") {
		t.Fatalf("plan node: %v", err)
	}

	// the nonce facts carry the instrument id; the plan node and params do not
	in = killBindInput(m)
	in.InstrumentID = killLoneSurrogate
	if _, err := Ap2BuildPcaPaymentBinding(in); err == nil || !strings.Contains(err.Error(), "lone surrogate") {
		t.Fatalf("nonce: %v", err)
	}

	in = killBindInput(m)
	in.AgentSecret = []byte{1, 2, 3}
	_, want := KeyPairFromSeed(in.AgentSecret)
	if want == nil {
		t.Fatal("a 3-byte seed was accepted")
	}
	if _, err := Ap2BuildPcaPaymentBinding(in); err == nil || err.Error() != want.Error() {
		t.Fatalf("signer: %v want %v", err, want)
	}

	in = killBindInput(m)
	noGrant := map[string]any{}
	for k, v := range m.Mandate {
		if k != "grant" {
			noGrant[k] = v
		}
	}
	in.Mandate = noGrant
	if _, err := Ap2BuildPcaPaymentBinding(in); err == nil || !strings.Contains(err.Error(), "the mandate carries no grant") {
		t.Fatalf("grant: %v", err)
	}
}

func TestKill4Ap2BindingCosignDoesNotMutateBuilt(t *testing.T) {
	m := killFixClosedMandate(t)
	in := killBindInput(m)
	var seen map[string]any
	share := map[string]any{"k": "v"}
	in.Cosign = func(p map[string]any) any { seen = p; return share }
	out, err := Ap2BuildPcaPaymentBinding(in)
	if err != nil {
		t.Fatal(err)
	}
	if seen == nil {
		t.Fatal("cosign not called")
	}
	if _, has := seen["threshold"]; has {
		t.Fatalf("the built PCActn handed to cosign was mutated: %v", seen)
	}
	if _, has := out["threshold"]; !has {
		t.Fatalf("the wire claim lost the threshold: %v", out)
	}
}
