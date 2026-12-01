package pca

import (
	"crypto/rand"
	"math/big"
	"strings"
	"testing"
)

// A seeded draw equal to the rejection limit is discarded (the limit itself is not below it), so the next draw is returned.
func TestN4zMpcFieldRngRejectsADrawAtTheLimit(t *testing.T) {
	seed := new(big.Int).SetUint64(0x56c7ff1fceeb12c9) // the splitmix64 state whose first output is exactly mpcLimit
	probe := NewMpcFieldRng(seed)
	if u := probe.nextU64(); u != mpcLimit {
		t.Fatalf("fixture: first draw %x, want the limit", u)
	}
	second := probe.nextU64()
	if second >= mpcLimit || second%mpcPrimeU64 == 0 {
		t.Fatalf("fixture: second draw %x", second)
	}
	if got := NewMpcFieldRng(seed).Next(); got.Uint64() != second%mpcPrimeU64 {
		t.Fatalf("got %v, want %d", got, second%mpcPrimeU64)
	}
}

type n4zByteReader struct{ data []byte }

func (r *n4zByteReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// The secure source rejects a draw at or above the limit and returns the next one.
func TestN4zMpcSecureFieldRngRejectsADrawAboveTheLimit(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	rand.Reader = &n4zByteReader{data: []byte{255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 5}}
	if got := (MpcSecureFieldRng{}).Next(); got.Int64() != 5 {
		t.Fatalf("got %v, want 5", got)
	}
}

func TestN4zMpcSetupMacRefusesTooManyParties(t *testing.T) {
	if c, err := MpcSetupMac(MpcMaxParties+1, NewMpcFieldRng(big.NewInt(1)), 1); err == nil || c != nil {
		t.Fatalf("got %v %v", c, err)
	}
}

func TestN4zMpcAddPublicAuthChecksEachOperandLength(t *testing.T) {
	const want = "addPublicAuth: shared value and MAC context disagree on the party count"
	ctx, err := MpcSetupMac(2, NewMpcFieldRng(big.NewInt(2)), 1)
	if err != nil {
		t.Fatal(err)
	}
	two, one := l4cBigs(1, 2), l4cBigs(1)
	short := *ctx
	short.AlphaShares = ctx.AlphaShares[:1]
	for name, c := range map[string]struct {
		x MpcAuthSV
		c *MpcMacContext
	}{
		"value": {MpcAuthSV{Value: one, Mac: two}, ctx},
		"mac":   {MpcAuthSV{Value: two, Mac: one}, ctx},
		"alpha": {MpcAuthSV{Value: two, Mac: two}, &short},
	} {
		if _, err := MpcAddPublicAuth(c.x, big.NewInt(1), c.c); err == nil || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestN4zMpcAddPublicAuthChecksEachExtraMacLength(t *testing.T) {
	const want = "addPublicAuth: extra MAC party count mismatch"
	ctx, err := MpcSetupMac(2, NewMpcFieldRng(big.NewInt(3)), 2)
	if err != nil {
		t.Fatal(err)
	}
	two, one := l4cBigs(1, 2), l4cBigs(1)
	if _, err := MpcAddPublicAuth(MpcAuthSV{Value: two, Mac: two, ExtraMac: [][]*big.Int{one}}, big.NewInt(1), ctx); err == nil || err.Error() != want {
		t.Errorf("short extra MAC row: %v", err)
	}
	short := *ctx
	short.ExtraKeys = []MpcMacKey{{AlphaShares: ctx.ExtraKeys[0].AlphaShares[:1], Alpha: ctx.ExtraKeys[0].Alpha}}
	if _, err := MpcAddPublicAuth(MpcAuthSV{Value: two, Mac: two, ExtraMac: [][]*big.Int{two}}, big.NewInt(1), &short); err == nil || err.Error() != want {
		t.Errorf("short extra alpha shares: %v", err)
	}
}

// A MAC deviation that names no key lands on key 0 and is caught by the MAC-check.
func TestN4zMpcMacDeviationDefaultsToKeyZero(t *testing.T) {
	res, err := l4dRun(l4dNewOffline(t), []MpcDeviation{{OpenIndex: 0, Party: 0, MacDelta: big.NewInt(1)}})
	if err == nil || res != nil || !strings.Contains(err.Error(), "MAC-check FAILED (key 0)") {
		t.Fatalf("got %v %v", res, err)
	}
}

// Without a Q the default is used.
func TestN4zMpcMaliciousDefaultsQ(t *testing.T) {
	vs := []MpcDecisionVector{{1, 1, 0}, {1, 1, 0}}
	res, err := MpcComposeSecureMalicious(vs, &MpcMaliciousConfig{InsecureTrustedDealer: true, Seed: big.NewInt(5)})
	if err != nil || res.Q != MpcDefaultQ {
		t.Fatalf("got %v %v", res, err)
	}
}

// A MAC context with too few keys is refused by the engine, not run.
func TestN4zMpcMaliciousRefusesAWeakMacContext(t *testing.T) {
	off := l4dNewOffline(t)
	ctx, err := MpcSetupMac(2, NewMpcFieldRng(big.NewInt(12)), 1)
	if err != nil {
		t.Fatal(err)
	}
	off.ctx = ctx
	res, err := l4dRun(off, nil)
	if err == nil || res != nil || !strings.Contains(err.Error(), "SpdzEngine: MAC context gives only") {
		t.Fatalf("got %v %v", res, err)
	}
}

// A malformed input sharing makes the OR of a thermometer column fail, and that error is what the run returns.
func TestN4zMpcMaliciousSurfacesAnOrFailure(t *testing.T) {
	off := l4dNewOffline(t)
	off.input = func(call int, v MpcAuthSV) (MpcAuthSV, error) {
		if call == 3 { // the first bit of the first thermometer column
			v.Value, v.Mac = v.Value[:1], v.Mac[:1]
		}
		return v, nil
	}
	res, err := l4dRun(off, nil)
	l4dWantErr(t, res, err, l4dPubCount)
}
