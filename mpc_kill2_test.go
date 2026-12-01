package pca

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

// l4dSeqRng yields the scripted values first, then a constant.
type l4dSeqRng struct {
	first []int64
	rest  int64
	n     int
}

func (r *l4dSeqRng) Next() *big.Int {
	r.n++
	if len(r.first) > 0 {
		v := r.first[0]
		r.first = r.first[1:]
		return big.NewInt(v)
	}
	return big.NewInt(r.rest)
}

// l4dOffline is a two-party offline provider whose triples and inputs can be replaced per call.
type l4dOffline struct {
	n       int
	ctx     *MpcMacContext
	rng     MpcFieldSource
	triples int
	inputs  int
	owners  []int
	triple  func(call int, t *MpcAuthTriple) (*MpcAuthTriple, error)
	input   func(call int, v MpcAuthSV) (MpcAuthSV, error)
}

func l4dNewOffline(t *testing.T) *l4dOffline {
	t.Helper()
	rng := NewMpcFieldRng(big.NewInt(11))
	ctx, err := MpcSetupMac(2, rng, MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	return &l4dOffline{n: 2, ctx: ctx, rng: rng}
}

func (o *l4dOffline) N() int                    { return o.n }
func (o *l4dOffline) MacContext() *MpcMacContext { return o.ctx }
func (o *l4dOffline) GenAuthTriple() (*MpcAuthTriple, error) {
	o.triples++
	t, err := MpcGenAuthTriple(o.ctx, o.rng)
	if err != nil {
		return nil, err
	}
	if o.triple != nil {
		return o.triple(o.triples, t)
	}
	return t, nil
}
func (o *l4dOffline) AuthInput(value *big.Int, owner int) (MpcAuthSV, error) {
	o.inputs++
	o.owners = append(o.owners, owner)
	v, err := MpcAuthShare(value, o.ctx, o.rng)
	if err != nil {
		return MpcAuthSV{}, err
	}
	if o.input != nil {
		return o.input(o.inputs, v)
	}
	return v, nil
}

func l4dRun(off MpcOfflineProvider, devs []MpcDeviation) (*MpcMaliciousResult, error) {
	q := 1
	vs := []MpcDecisionVector{{1, 1, 0}, {1, 1, 0}}
	return MpcComposeSecureMalicious(vs, &MpcMaliciousConfig{Q: &q, Offline: off, Deviations: devs})
}

const (
	l4dPartyCount = "authenticated shared values must have the same party count"
	l4dPubCount   = "addPublicAuth: shared value and MAC context disagree on the party count"
	l4dBadParty   = "Deviation.party out of range"
)

func l4dWantErr(t *testing.T, res *MpcMaliciousResult, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want || res != nil {
		t.Fatalf("got res=%v err=%v want error %q", res, err, want)
	}
}

func TestL4dMaliciousHappyPathUsesTheProvider(t *testing.T) {
	off := l4dNewOffline(t)
	res, err := l4dRun(off, nil)
	if err != nil || res.Composed != (MpcComposedDecision{1, 1, 0}) || res.Opens != 15 || res.Multiplications != 5 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if off.inputs != 10 || off.triples != 5 {
		t.Fatalf("inputs %d triples %d", off.inputs, off.triples)
	}
	for i, o := range off.owners {
		if o != i%2 {
			t.Fatalf("owners %v", off.owners)
		}
	}
}

func TestL4dTripleSourceFailures(t *testing.T) {
	down := errors.New("l4d: triple source down")
	for _, call := range []int{1, 2, 5} {
		off := l4dNewOffline(t)
		off.triple = func(c int, tr *MpcAuthTriple) (*MpcAuthTriple, error) {
			if c == call {
				return nil, down
			}
			return tr, nil
		}
		res, err := l4dRun(off, nil)
		l4dWantErr(t, res, err, down.Error())
	}
	for _, call := range []int{1, 2} {
		off := l4dNewOffline(t)
		off.triple = func(c int, tr *MpcAuthTriple) (*MpcAuthTriple, error) {
			if c == call {
				tr.A.Value = tr.A.Value[:1]
			}
			return tr, nil
		}
		res, err := l4dRun(off, nil)
		l4dWantErr(t, res, err, l4dPartyCount)
	}
}

func TestL4dInputSourceFailures(t *testing.T) {
	down := errors.New("l4d: input source down")
	for _, call := range []int{1, 3} {
		off := l4dNewOffline(t)
		off.input = func(c int, v MpcAuthSV) (MpcAuthSV, error) {
			if c == call {
				return MpcAuthSV{}, down
			}
			return v, nil
		}
		res, err := l4dRun(off, nil)
		l4dWantErr(t, res, err, down.Error())
	}
	for _, call := range []int{3, 4} {
		off := l4dNewOffline(t)
		off.input = func(c int, v MpcAuthSV) (MpcAuthSV, error) {
			if c == call {
				v.Value = v.Value[:1]
			}
			return v, nil
		}
		res, err := l4dRun(off, nil)
		l4dWantErr(t, res, err, l4dPubCount)
	}
}

func TestL4dOpenFailuresPropagate(t *testing.T) {
	// opens 0..9 are the Beaver d/e pairs, 10 is out:allow, 11..13 out:t.ge, 14 out:r.ge
	for _, idx := range []int{10, 11, 14} {
		res, err := l4dRun(l4dNewOffline(t), []MpcDeviation{{OpenIndex: idx, Party: 9}})
		l4dWantErr(t, res, err, l4dBadParty)
	}
}

func TestL4dBeaverMulAuthReportsAFailedEOpening(t *testing.T) {
	rng := NewMpcFieldRng(big.NewInt(3))
	ctx, err := MpcSetupMac(2, rng, MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MpcAuthShare(big.NewInt(3), ctx, rng)
	y, _ := MpcAuthShare(big.NewInt(4), ctx, rng)
	tr, err := MpcGenAuthTriple(ctx, rng)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{{OpenIndex: 1, Party: 9}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MpcBeaverMulAuth(x, y, tr, ctx, eng, "m"); err == nil || err.Error() != l4dBadParty {
		t.Fatalf("got %v", err)
	}
}

func TestL4dProviderPartyCountMustMatch(t *testing.T) {
	off := l4dNewOffline(t)
	off.n = 3
	res, err := l4dRun(off, nil)
	l4dWantErr(t, res, err, "composeSecureMalicious: offline provider party count != number of vectors")
}

func TestL4dNoDealerSetupFailureIsReturned(t *testing.T) {
	vs := make([]MpcDecisionVector, MpcMaxParties+1)
	for i := range vs {
		vs[i] = MpcDecisionVector{1, 1, 0}
	}
	res, err := MpcComposeSecureMalicious(vs, nil)
	l4dWantErr(t, res, err, "NoDealerOffline: n must be a positive integer")
}

func TestL4dDealerFaultAppliesWithoutVerification(t *testing.T) {
	q := 1
	no := false
	vs := []MpcDecisionVector{{1, 1, 0}, {1, 1, 0}}
	run := func(f *MpcDealerFault) *MpcMaliciousResult {
		res, err := MpcComposeSecureMalicious(vs, &MpcMaliciousConfig{
			Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true,
			Dealer: &MpcDealerOptions{VerifyTriples: &no, Fault: f},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := run(nil); r.Composed.Allow != 1 || r.TriplesVerified {
		t.Fatalf("honest: %+v", r)
	}
	if r := run(&MpcDealerFault{KeepCDelta: big.NewInt(1)}); r.Composed.Allow != 0 {
		t.Fatalf("a lying unverified dealer must change the product: %+v", r)
	}
}

func TestL4dDealerPartnerCountIsHonoured(t *testing.T) {
	q, zero := 1, 0
	vs := []MpcDecisionVector{{1, 1, 0}, {1, 1, 0}}
	res, err := MpcComposeSecureMalicious(vs, &MpcMaliciousConfig{
		Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true,
		Dealer: &MpcDealerOptions{Partners: &zero},
	})
	l4dWantErr(t, res, err, "genTripleWithPartners: partners must be in [1, 8]")
}

func TestL4dOpenAppliesADeviationOnlyAtItsIndex(t *testing.T) {
	rng := NewMpcFieldRng(big.NewInt(4))
	ctx, err := MpcSetupMac(2, rng, MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MpcAuthShare(big.NewInt(7), ctx, rng)
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{{OpenIndex: 1, Party: 0, ValueDelta: big.NewInt(5)}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int64{7, 12} {
		v, err := eng.Open(x, "o")
		if err != nil || v.Int64() != want {
			t.Fatalf("open %d = %v, %v want %d", i, v, err, want)
		}
	}
}

func TestL4dMacCheckWithNothingOpenedDrawsNothing(t *testing.T) {
	ctx, err := MpcSetupMac(2, NewMpcFieldRng(big.NewInt(4)), MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewMpcSpdzEngine(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	rng := &l4dSeqRng{rest: 3}
	if err := eng.MacCheck(rng); err != nil || rng.n != 0 {
		t.Fatalf("err=%v draws=%d", err, rng.n)
	}
}

func l4dLyingBatch(t *testing.T) (*MpcMacContext, []MpcTripleWithPartners) {
	t.Helper()
	ctx, err := MpcSetupMac(2, NewMpcFieldRng(big.NewInt(7)), MpcMacKeys)
	if err != nil {
		t.Fatal(err)
	}
	d, err := MpcGenTripleWithPartners(ctx, NewMpcFieldRng(big.NewInt(9)), 1, &MpcDealerFault{KeepCDelta: big.NewInt(3)})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, []MpcTripleWithPartners{*d}
}

func TestL4dSacrificeResidualScalesWithTheChallenge(t *testing.T) {
	// tau = e*delta for a lying keep triple, so the abort text exposes the challenge actually used.
	ctx, batch := l4dLyingBatch(t)
	_, err := MpcSacrificeVerify(batch, ctx, &l4dSeqRng{rest: 2}, nil)
	var ab *MpcMacCheckAbort
	if !errors.As(err, &ab) || !strings.Contains(ab.Msg, "residual tau=6 !=") {
		t.Fatalf("got %v", err)
	}
}

func TestL4dSacrificeReplacesAZeroChallengeWithOne(t *testing.T) {
	// with e = 0 the lie would vanish (tau = 0); the zero draw must become 1 so tau = delta = 3.
	ctx, batch := l4dLyingBatch(t)
	_, err := MpcSacrificeVerify(batch, ctx, &l4dSeqRng{first: []int64{0}, rest: 5}, nil)
	var ab *MpcMacCheckAbort
	if !errors.As(err, &ab) || !strings.Contains(ab.Msg, "residual tau=3 !=") {
		t.Fatalf("got %v", err)
	}
}

func TestL4dSacrificeSurfacesAPartnerShapeError(t *testing.T) {
	ctx, batch := l4dLyingBatch(t)
	batch[0].Partners[0].A.Value = batch[0].Partners[0].A.Value[:1]
	_, err := MpcSacrificeVerify(batch, ctx, &l4dSeqRng{rest: 2}, nil)
	if err == nil || err.Error() != l4dPartyCount {
		t.Fatalf("got %v", err)
	}
}
