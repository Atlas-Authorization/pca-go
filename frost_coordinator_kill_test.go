package pca

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fckTransport wraps a real signer and may rewrite its round-1 response.
type fckTransport struct {
	svc    *GuardianSignerService
	tamper func(resp map[string]any)
}

func (f fckTransport) Identifier() int64 { return f.svc.Identifier() }
func (f fckTransport) Round1(req map[string]any) (map[string]any, error) {
	resp := f.svc.Round1(req)
	if f.tamper != nil {
		f.tamper(resp)
	}
	return resp, nil
}
func (f fckTransport) Round2(req map[string]any) (map[string]any, error) { return f.svc.Round2(req), nil }

func fckSigner(t *testing.T, id int64, tamper func(map[string]any)) (fckTransport, FrostVerificationShare) {
	t.Helper()
	o := fssBase()
	o.Identifier = id
	svc, err := NewGuardianSignerService(o)
	if err != nil {
		t.Fatal(err)
	}
	pkS, _ := svc.ProofOfPossession()["publicKey"].(string)
	pk, ok := DecodeB64uStrict(pkS, 32)
	if !ok {
		t.Fatalf("bad verification key %q", pkS)
	}
	return fckTransport{svc, tamper}, FrostVerificationShare{Identifier: id, PublicKey: pk}
}

func fckCoordinator(t *testing.T, threshold int, signers []SignerTransport, vs []FrostVerificationShare, timeout *float64, timer func(float64) (<-chan struct{}, func())) *NetworkCoordinator {
	t.Helper()
	c, err := NewNetworkCoordinator(NetworkCoordinatorOptions{GroupPublicKey: fssBase().GroupPublicKey, Threshold: threshold, Signers: signers, VerificationShares: vs,
		NewSessionID: func() (string, error) { return "s1", nil }, TimeoutMs: timeout, NewTimer: timer})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKillCoordinatorRound1CanonicalFailureIsAnEquivocationRefusal(t *testing.T) {
	tr, vs := fckSigner(t, 1, func(resp map[string]any) { resp["commitment"] = map[string]any{"x": "\xed\xa0\x80"} })
	c := fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs}, nil, nil)
	_, err := c.Sign([]byte("m"), nil, nil, nil)
	var ce *CoordinatorError
	if !errors.As(err, &ce) || len(ce.Refusals) != 1 || ce.Refusals[0].Reason != "equivocation check failed" {
		t.Fatalf("a commitment the guard cannot hash must be refused generically: %#v", err)
	}
}

func TestKillCoordinatorChoosesEachNamedSignerOnce(t *testing.T) {
	t1, v1 := fckSigner(t, 1, nil)
	t2, v2 := fckSigner(t, 2, nil)
	c := fckCoordinator(t, 2, []SignerTransport{t1, t2}, []FrostVerificationShare{v1, v2}, nil, nil)
	_, err := c.Sign([]byte("m"), nil, []int64{1, 1}, nil)
	if err == nil || err.Error() != "coordinator: only 1 signer(s) selected, need t=2" {
		t.Fatalf("a repeated id names one signer: %v", err)
	}
}

func TestKillCoordinatorDefaultTimerAndBufferedOutcome(t *testing.T) {
	tr, vs := fckSigner(t, 1, nil)
	window := 5000.0
	c := fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs}, nil, nil)
	if _, err := c.Sign(nil, nil, nil, &window); err == nil || !strings.Contains(err.Error(), "message must be bytes") {
		t.Fatalf("the real clock must start and the session run: %v", err)
	}
	// a deadline that has already passed: the session goroutine must still finish (its outcome is buffered)
	fired := func(float64) (<-chan struct{}, func()) {
		ch := make(chan struct{})
		close(ch)
		return ch, func() {}
	}
	c = fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs}, &window, fired)
	before := runtime.NumGoroutine()
	for i := 0; i < 40; i++ {
		_, _ = c.Sign(nil, nil, nil, nil)
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before+5 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+5 {
		t.Fatalf("session goroutines leaked after a deadline: %d before, %d after", before, n)
	}
}
