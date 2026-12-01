package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"testing"
)

// A checkout whose merchant key cannot be resolved is refused (no resolver, or a resolver with no answer), without calling anything nil.
func TestN7yAp2VerifyCheckoutChainNeedsAMerchantKey(t *testing.T) {
	jwt, err := Ap2SignJwtEs256(map[string]any{"alg": "ES256"}, map[string]any{"id": "c1"}, ap2KeyFor("merchant"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: ap2k2Hop(ap2k2CheckoutOpen(t)), CheckoutJwt: jwt})
	if err != nil {
		t.Fatal(err)
	}
	const want = "checkout_jwt: no merchant key for this header"
	r := Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	if r.OK || r.Reason != want {
		t.Errorf("no resolver: ok=%v %q", r.OK, r.Reason)
	}
	r = Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain(),
		ResolveMerchantKey: func(map[string]any) map[string]any { return nil }})
	if r.OK || r.Reason != want {
		t.Errorf("resolver without a key: ok=%v %q", r.OK, r.Reason)
	}
}

// A signing failure while presenting a closed mandate is reported, not swallowed (Go may panic or return an error for an unusable scalar).
func TestN7yAp2PresentClosedRefusesAnUnusableAgentKey(t *testing.T) {
	c := elliptic.P256()
	kp := &Ap2KeyPair{priv: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: c, X: c.Params().Gx, Y: c.Params().Gy}, D: new(big.Int).Set(c.Params().N)}}
	hop := ap2k2Hop(ap2k2CheckoutOpen(t))
	hop.AgentKey = kp
	panicked := false
	var tok string
	var err error
	func() {
		defer func() { panicked = recover() != nil }()
		tok, err = Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: hop, CheckoutJwt: "a.b.c"})
	}()
	if !panicked && (err == nil || tok != "") {
		t.Errorf("signing with an out-of-range scalar: %q %v", tok, err)
	}
}
