package pca

import (
	"math"
	"strings"
	"testing"
)

// A PCActn whose chain root is not an object has no issuer to match, so it is refused as a root-issuer mismatch before any grant
// is derived from it (the "must be objects" verdict is unreachable here: a grant is always an object when one is supplied).
func TestK14xA2AVerifyPcaNoGrantObject(t *testing.T) {
	p := map[string]any{"cap_chain": []any{"root"}}
	issuer := "someone"
	res, err := a2acVerifyPca(p, A2AVerifyOptions{ExpectedRootIssuer: &issuer}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["ok"] != false || res["reason"] != "chain root issuer does not match the expected principal" {
		t.Fatalf("got %v", res)
	}
}

// An answer message for a need with no canonical form is an error, not a message.
func TestK14xA2AAnswerMessageNeedWithoutCanonicalForm(t *testing.T) {
	m, err := A2AAnswerMessage(map[string]any{"x": math.NaN()}, map[string]any{}, "m1")
	if err == nil || m != nil {
		t.Fatalf("want an error and no message, got %v %v", m, err)
	}
}

// A push check with a null side is an error, never a verdict.
func TestK14xA2ACheckPushNotificationNullSides(t *testing.T) {
	both := map[string]any{"token": "tok", "taskId": "t1"}
	for _, c := range [][2]any{{nil, both}, {both, nil}} {
		r, err := A2ACheckPushNotification(c[0], c[1])
		if err == nil || r != nil || err.Error() != "Cannot read properties of null" {
			t.Fatalf("%v %v", r, err)
		}
	}
}

// A delegation of one verifying hop is ok and reports that hop's chain ids.
func TestK14xA2AVerifyDelegationVerifyingHop(t *testing.T) {
	g := killFixGrant(t)
	pca := killFixPCActn(t, g, killAction{})
	task, err := A2AAttachPcaToTask(map[string]any{"id": "t1"}, pca)
	if err != nil {
		t.Fatal(err)
	}
	res, err := A2AVerifyDelegation([]A2ADelegationHop{{Task: task, Opts: killFixA2AOpts(g, pca)}})
	if err != nil {
		t.Fatal(err)
	}
	chains, _ := res["chains"].([]any)
	if res["ok"] != true || len(chains) != 1 {
		t.Fatalf("a verifying hop is ok: %v", res)
	}
}

// A negative-zero amount is not a non-negative integer in minor units.
func TestK14xA2AMandateNegativeZeroAmount(t *testing.T) {
	f := n2wMandate(t, nil)
	cs := n2wCopy(f.cs)
	cs["amount"] = map[string]any{"currency": "USD", "value": math.Copysign(0, -1)}
	const want = "payment mandate amount is malformed (value must be a non-negative integer in minor units)"
	if why := a2acMandateBindingError(cs, f.pca, f.params, f.opts); why != want {
		t.Fatalf("got %q", why)
	}
}

// A signer set that is supplied but does not back the PCActn does not back a human_present claim.
func TestK14xA2AMandateUnbackingSignerSet(t *testing.T) {
	f := n2wMandate(t, nil)
	set, _ := n2wHumanSet(t, f.pca)
	hp := n2wCopy(f.cs)
	hp["human_present"] = true
	o := f.opts
	o.HumanSignerSet = set
	if why := a2acMandateBindingError(hp, f.pca, f.params, o); !strings.HasPrefix(why, "payment mandate claims human_present") {
		t.Fatalf("got %q", why)
	}
}

// A PCActn that is neither an object nor a list is refused by name once the mandate is bound to its digest.
func TestK14xA2AVerifyPaymentMandateNonObjectPca(t *testing.T) {
	f := n2wMandate(t, nil)
	pca := "not an object"
	d, err := HashCanonical(pca)
	if err != nil {
		t.Fatal(err)
	}
	x := n2wCopy(f.cs["x_pca"].(map[string]any))
	x["pcactn_digest"] = d
	cs := n2wCopy(f.cs)
	cs["x_pca"] = x
	mand := n2wCopy(f.mand)
	mand["credentialSubject"] = cs
	res, err := A2AVerifyPaymentMandate(mand, pca, f.opts)
	if err != nil || res["ok"] != false || res["reason"] != "PCActn is not an object" {
		t.Fatalf("got %v %v", res, err)
	}
}
