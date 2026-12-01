package pca

import (
	"errors"
	"testing"
	"time"
)

// p7xTr is a signer transport whose rounds can be replaced.
type p7xTr struct {
	fckTransport
	r1 func(map[string]any) (map[string]any, error)
	r2 func(map[string]any) (map[string]any, error)
}

func (p p7xTr) Round1(req map[string]any) (map[string]any, error) {
	if p.r1 != nil {
		return p.r1(req)
	}
	return p.fckTransport.Round1(req)
}

func (p p7xTr) Round2(req map[string]any) (map[string]any, error) {
	if p.r2 != nil {
		return p.r2(req)
	}
	return p.fckTransport.Round2(req)
}

func p7xCopyMap(m map[string]any) map[string]any {
	c := map[string]any{}
	for k, v := range m {
		c[k] = v
	}
	return c
}

// A session id that cannot be drawn ends the session with that error.
func TestP7xCoordinatorSessionIDFailureIsReturned(t *testing.T) {
	tr, vs := fckSigner(t, 1, nil)
	boom := errors.New("no session id")
	c, err := NewNetworkCoordinator(NetworkCoordinatorOptions{GroupPublicKey: fssBase().GroupPublicKey, Threshold: 1, Signers: []SignerTransport{tr},
		VerificationShares: []FrostVerificationShare{vs}, NewSessionID: func() (string, error) { return "", boom }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Sign([]byte("m"), nil, nil, nil)
	if res != nil || !errors.Is(err, boom) {
		t.Fatalf("%v %v", res, err)
	}
}

// Every way a round-1 proof of possession can be wrong is refused on its own.
func TestP7xCoordinatorRefusesEachBadProofOfPossession(t *testing.T) {
	const want = "invalid or missing proof-of-possession (rogue-key defense)"
	other2, _ := fckSigner(t, 2, nil)
	otherKey := l4ManualPop(t, 1, l4PopBytes(5, 32), fssBase().GroupPublicKey)
	for name, tamper := range map[string]func(resp map[string]any){
		"absent":        func(resp map[string]any) { delete(resp, "pop") },
		"bad id":        func(resp map[string]any) { p := p7xCopyMap(resp["pop"].(map[string]any)); p["identifier"] = "x"; resp["pop"] = p },
		"other signer":  func(resp map[string]any) { resp["pop"] = other2.svc.ProofOfPossession() },
		"other key":     func(resp map[string]any) { resp["pop"] = otherKey },
		"bad signature": func(resp map[string]any) { p := p7xCopyMap(resp["pop"].(map[string]any)); p["s"] = b64.EncodeToString(append([]byte{1}, make([]byte, 31)...)); resp["pop"] = p },
	} {
		tr, vs := fckSigner(t, 1, tamper)
		c := fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs}, nil, nil)
		_, err := c.Sign([]byte("m"), nil, nil, nil)
		var ce *CoordinatorError
		if !errors.As(err, &ce) || len(ce.Refusals) != 1 || ce.Refusals[0].Reason != want {
			t.Errorf("%s: %#v", name, err)
		}
	}
}

// Every round-2 response that carries no share is its own refusal; the walk over the responses does not stop at the first.
func TestP7xCoordinatorCollectsEveryRound2Refusal(t *testing.T) {
	noShare := func(map[string]any) (map[string]any, error) { return map[string]any{"ok": true, "identifier": jsNumber(1)}, nil }
	t1, v1 := fckSigner(t, 1, nil)
	t2, v2 := fckSigner(t, 2, nil)
	c := fckCoordinator(t, 2, []SignerTransport{p7xTr{fckTransport: t1, r2: noShare}, p7xTr{fckTransport: t2, r2: noShare}},
		[]FrostVerificationShare{v1, v2}, nil, nil)
	_, err := c.Sign([]byte("m"), nil, nil, nil)
	var ce *CoordinatorError
	if !errors.As(err, &ce) || len(ce.Refusals) != 2 || ce.Refusals[0].Reason != "equivocation check failed" || ce.Refusals[1].Reason != "equivocation check failed" {
		t.Fatalf("%#v", err)
	}
}

// A commitment that cannot be decoded ends the aggregation with the decoder's error.
func TestP7xCoordinatorBadCommitmentIsReturnedFromAggregation(t *testing.T) {
	tr, vs := fckSigner(t, 1, func(resp map[string]any) {
		resp["commitment"] = map[string]any{"identifier": jsNumber(1), "hiding": "x", "binding": "y"}
	})
	share := b64.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	ok := func(map[string]any) (map[string]any, error) {
		return map[string]any{"ok": true, "identifier": jsNumber(1), "sig_share": share}, nil
	}
	c := fckCoordinator(t, 1, []SignerTransport{p7xTr{fckTransport: tr, r2: ok}}, []FrostVerificationShare{vs}, nil, nil)
	res, err := c.Sign([]byte("m"), nil, nil, nil)
	if res != nil || err == nil || err.Error() != "bad commitment point encoding" {
		t.Fatalf("%v %v", res, err)
	}
}

// A commitment with no numeric identifier names no verification share, even when a share is on record for identifier 0.
func TestP7xCoordinatorCommitmentWithoutIdentifierHasNoShare(t *testing.T) {
	tr, vs := fckSigner(t, 1, func(resp map[string]any) {
		resp["commitment"] = map[string]any{"identifier": "x", "hiding": "x", "binding": "y"}
	})
	zero := FrostVerificationShare{Identifier: 0, PublicKey: vs.PublicKey}
	c := fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs, zero}, nil, nil)
	_, err := c.Sign([]byte("m"), nil, nil, nil)
	if err == nil || err.Error() != "coordinator: missing a verification share for a signer in the set" {
		t.Fatalf("%v", err)
	}
}

// The real clock: a slow session is cut off at the window, and a window that is long enough is not.
func TestP7xCoordinatorRealClockWindow(t *testing.T) {
	slow := func(d time.Duration) func(map[string]any) (map[string]any, error) {
		return func(map[string]any) (map[string]any, error) {
			time.Sleep(d)
			return nil, errors.New("late")
		}
	}
	tr, vs := fckSigner(t, 1, nil)
	long := 60000.0
	c := fckCoordinator(t, 1, []SignerTransport{p7xTr{fckTransport: tr, r1: slow(100 * time.Millisecond)}}, []FrostVerificationShare{vs}, nil, nil)
	_, err := c.Sign([]byte("m"), nil, nil, &long)
	var to *CoordinatorTimeoutError
	if err == nil || errors.As(err, &to) {
		t.Fatalf("a long window must let the session finish: %v", err)
	}
	short := 50.0
	c = fckCoordinator(t, 1, []SignerTransport{p7xTr{fckTransport: tr, r1: slow(1500 * time.Millisecond)}}, []FrostVerificationShare{vs}, nil, nil)
	_, err = c.Sign([]byte("m"), nil, nil, &short)
	if !errors.As(err, &to) || to.TimeoutMs != 50 {
		t.Fatalf("a short window must cut the session off: %v", err)
	}
}
