package pca

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

func p1xCtx(t *testing.T, n, keys int) (*MpcMacContext, *MpcFieldRng) {
	t.Helper()
	rng := NewMpcFieldRng(big.NewInt(91))
	ctx, err := MpcSetupMac(n, rng, keys)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, rng
}

func p1xWantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

// p1xTrunc keeps only the first party of an authenticated sharing.
func p1xTrunc(x MpcAuthSV) MpcAuthSV {
	extra := make([][]*big.Int, len(x.ExtraMac))
	for l := range extra {
		extra[l] = x.ExtraMac[l][:1]
	}
	return MpcAuthSV{x.Value[:1], x.Mac[:1], extra}
}

// A draw of exactly 2^64-8 is rejected (2^64-8 is 0 mod p), so the next draw is returned.
func TestP1xMpcFieldRngRejectsTheLimitDraw(t *testing.T) {
	r := NewMpcFieldRng(big.NewInt(6253247119707804361))
	if got := r.Next(); got.String() != "148431227879603700" {
		t.Fatalf("got %s", got)
	}
}

func TestP1xMpcSpdzEngineSoundnessFloorMessage(t *testing.T) {
	ctx, _ := p1xCtx(t, 2, 1)
	_, err := NewMpcSpdzEngine(ctx, nil)
	p1xWantErr(t, err, "only 60 bits of statistical soundness (< 100)")
}

func TestP1xMpcSetupMacRejectsZeroParties(t *testing.T) {
	_, err := MpcSetupMac(0, NewMpcFieldRng(big.NewInt(1)), 2)
	p1xWantErr(t, err, "setupMac: n must be a positive integer")
}

func TestP1xMpcAddPublicSVNoShares(t *testing.T) {
	if o, err := MpcAddPublicSV(nil, big.NewInt(1)); err == nil || o != nil {
		t.Fatalf("got %v %v", o, err)
	}
}

func TestP1xMpcGenTripleZeroParties(t *testing.T) {
	if tr, err := MpcGenTriple(0, NewMpcFieldRng(big.NewInt(1))); err == nil || tr != nil {
		t.Fatalf("got %v %v", tr, err)
	}
}

func TestP1xMpcBeaverMulEmptyOperands(t *testing.T) {
	e := func() []*big.Int { return []*big.Int{} }
	o, err := MpcBeaverMul(e(), e(), &MpcTriple{e(), e(), e()}, nil)
	if err == nil || o != nil {
		t.Fatalf("got %v %v", o, err)
	}
	p1xWantErr(t, err, "no shares")
}

func TestP1xMpcComposeSecureNoParties(t *testing.T) {
	_, err := MpcComposeSecure(nil, nil, nil)
	p1xWantErr(t, err, "composeSecure: no parties (fail closed)")
}

func TestP1xMpcComposeSecureTooManyParties(t *testing.T) {
	vs := make([]MpcDecisionVector, MpcMaxParties+1)
	for i := range vs {
		vs[i] = MpcDecisionVector{1, 1, 0}
	}
	res, err := MpcComposeSecure(vs, nil, big.NewInt(3))
	if res != nil {
		t.Fatalf("result %v", res)
	}
	p1xWantErr(t, err, "n must be an integer in [1, 1024]")
}

func TestP1xMpcAddPublicAuthPartyCount(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	x, err := MpcAuthShare(big.NewInt(3), ctx, rng)
	if err != nil {
		t.Fatal(err)
	}
	x.Value = append(x.Value, new(big.Int))
	_, err = MpcAddPublicAuth(x, big.NewInt(1), ctx)
	p1xWantErr(t, err, "party count")
}

func TestP1xMpcOpenKeyCountMismatch(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	x, _ := MpcAuthShare(big.NewInt(3), ctx, rng)
	x.ExtraMac = nil
	eng, err := NewMpcSpdzEngine(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = eng.Open(x, "o")
	p1xWantErr(t, err, "key count")
}

// A MacDelta without a MacKey perturbs key 0, so the check reports key 0.
func TestP1xMpcOpenDefaultMacKeyIsZero(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	x, _ := MpcAuthShare(big.NewInt(3), ctx, rng)
	eng, err := NewMpcSpdzEngine(ctx, []MpcDeviation{{OpenIndex: 0, Party: 0, MacDelta: big.NewInt(1)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Open(x, "o"); err != nil {
		t.Fatal(err)
	}
	err = eng.MacCheck(rng)
	var ab *MpcMacCheckAbort
	if !errors.As(err, &ab) || !strings.Contains(ab.Msg, "(key 0)") {
		t.Fatalf("got %v", err)
	}
}

func TestP1xMpcSacrificeVerifyWithoutPartners(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	d, err := MpcGenTripleWithPartners(ctx, rng, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Partners = nil
	out, err := MpcSacrificeVerify([]MpcTripleWithPartners{*d}, ctx, rng, nil)
	var ab *MpcMacCheckAbort
	if out != nil || !errors.As(err, &ab) || !strings.Contains(ab.Msg, "without partners") {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestP1xMpcSacrificeVerifyShortPartnerB(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	d, err := MpcGenTripleWithPartners(ctx, rng, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Partners[0].B.Value = d.Partners[0].B.Value[:1]
	out, err := MpcSacrificeVerify([]MpcTripleWithPartners{*d}, ctx, rng, nil)
	var ab *MpcMacCheckAbort
	if out != nil || !errors.As(err, &ab) || !strings.Contains(ab.Msg, "does not share b") {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestP1xMpcSacrificeVerifyTauPartyCount(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	d, err := MpcGenTripleWithPartners(ctx, rng, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Keep.C = p1xTrunc(d.Keep.C)
	d.Partners[0].C = p1xTrunc(d.Partners[0].C)
	_, err = MpcSacrificeVerify([]MpcTripleWithPartners{*d}, ctx, rng, nil)
	p1xWantErr(t, err, "same party count")
}

func TestP1xMpcSacrificeVerifyTauOpenError(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	d, err := MpcGenTripleWithPartners(ctx, rng, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev := []MpcDeviation{{OpenIndex: 1, Party: 99, ValueDelta: big.NewInt(1)}}
	_, err = MpcSacrificeVerify([]MpcTripleWithPartners{*d}, ctx, rng, dev)
	p1xWantErr(t, err, "Deviation.party out of range")
}

// A mismatched triple is refused before any value is opened.
func TestP1xMpcBeaverMulAuthRefusesBeforeOpening(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	tr, err := MpcGenAuthTriple(ctx, rng)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MpcAuthShare(big.NewInt(2), ctx, rng)
	y, _ := MpcAuthShare(big.NewInt(3), ctx, rng)
	tr.C = p1xTrunc(tr.C)
	eng, err := NewMpcSpdzEngine(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = MpcBeaverMulAuth(x, y, tr, ctx, eng, "l")
	p1xWantErr(t, err, "same party count")
	if eng.OpenCount() != 0 {
		t.Fatalf("opened %d values before refusing", eng.OpenCount())
	}
}

var p1xVs = []MpcDecisionVector{{1, 1, 0}, {1, 2, 1}}

func TestP1xMpcMaliciousNilConfig(t *testing.T) {
	_, err := MpcComposeSecureMalicious([]MpcDecisionVector{{2, 1, 0}}, nil)
	p1xWantErr(t, err, "allow must be 0 or 1")
}

func TestP1xMpcMaliciousDealerPartnersOutOfRange(t *testing.T) {
	nine := 9
	q := 2
	_, err := MpcComposeSecureMalicious(p1xVs, &MpcMaliciousConfig{Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true, Dealer: &MpcDealerOptions{Partners: &nine}})
	p1xWantErr(t, err, "partners must be in [1, 8]")
}

func TestP1xMpcMaliciousMulOpenError(t *testing.T) {
	q := 2
	dev := []MpcDeviation{{OpenIndex: 0, Party: 7, ValueDelta: big.NewInt(1)}}
	_, err := MpcComposeSecureMalicious(p1xVs, &MpcMaliciousConfig{Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true, Deviations: dev})
	p1xWantErr(t, err, "Deviation.party out of range")
}

func TestP1xMpcMaliciousOutputOpenError(t *testing.T) {
	q := 1
	dev := []MpcDeviation{{OpenIndex: 0, Party: 7, ValueDelta: big.NewInt(1)}}
	_, err := MpcComposeSecureMalicious([]MpcDecisionVector{{1, 1, 0}}, &MpcMaliciousConfig{Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true, Deviations: dev})
	p1xWantErr(t, err, "Deviation.party out of range")
}

func TestP1xMpcMaliciousLyingDealerAborts(t *testing.T) {
	q := 2
	fault := &MpcDealerFault{KeepCDelta: big.NewInt(1)}
	_, err := MpcComposeSecureMalicious(p1xVs, &MpcMaliciousConfig{Q: &q, Seed: big.NewInt(5), InsecureTrustedDealer: true, Dealer: &MpcDealerOptions{Fault: fault}})
	var ab *MpcMacCheckAbort
	if !errors.As(err, &ab) || !strings.Contains(ab.Msg, "sacrifice FAILED") {
		t.Fatalf("got %v", err)
	}
}

type p1xOffline struct {
	ctx     *MpcMacContext
	rng     MpcFieldSource
	triples int
}

func (o *p1xOffline) N() int {
	return o.ctx.N
}

func (o *p1xOffline) MacContext() *MpcMacContext {
	return o.ctx
}

func (o *p1xOffline) GenAuthTriple() (*MpcAuthTriple, error) {
	o.triples++
	return MpcGenAuthTriple(o.ctx, o.rng)
}

func (o *p1xOffline) AuthInput(v *big.Int, owner int) (MpcAuthSV, error) {
	return MpcAuthShare(v, o.ctx, o.rng)
}

func TestP1xMpcMaliciousUsesTheOfflineProvider(t *testing.T) {
	ctx, rng := p1xCtx(t, 2, MpcMacKeys)
	off := &p1xOffline{ctx: ctx, rng: rng}
	q := 2
	res, err := MpcComposeSecureMalicious(p1xVs, &MpcMaliciousConfig{Q: &q, Offline: off})
	if err != nil {
		t.Fatal(err)
	}
	if res.OfflineMode != "no-dealer" || off.triples == 0 || off.triples != res.Multiplications {
		t.Fatalf("mode %s triples %d mults %d", res.OfflineMode, off.triples, res.Multiplications)
	}
}
