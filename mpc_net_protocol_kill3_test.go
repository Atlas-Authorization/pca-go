package pca

import (
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestP1xMpcRunPartyRefusesNoParties(t *testing.T) {
	_, err := MpcRunParty(MpcPartyConfig{ID: 0, N: 0, Q: 4, Input: MpcDecisionVector{Allow: 1, T: 1, RQuant: 0}, SessionID: "s"})
	var a *MpcNetAbort
	if !errors.As(err, &a) || a.Kind != "local" || !strings.Contains(a.Error(), "n must be >= 1") {
		t.Fatalf("got %v", err)
	}
}

func TestP1xMpcHonestRunAccounting(t *testing.T) {
	vs := []MpcDecisionVector{{Allow: 1, T: 1, RQuant: 0}, {Allow: 1, T: 1, RQuant: 0}}
	want, err := MpcComposeClear(vs, 4)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	outs := mpcpRun(t, MpcLaunchOptions{N: 2, Q: 4, Vectors: vs, DealerSeed: big.NewInt(41)})
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000
	for _, r := range mpcKillAllOK(t, outs) {
		if r.Composed != want {
			t.Errorf("party %d: composed %+v, want %+v", r.ID, r.Composed, want)
		}
		if r.WallMs <= 0 || r.WallMs > elapsedMs+50 {
			t.Errorf("party %d: WallMs %v is not milliseconds (the run took %v ms)", r.ID, r.WallMs, elapsedMs)
		}
		in := 0
		for _, s := range r.Rounds {
			if s.Rd == "mul0" {
				in = s.BytesIn
			}
		}
		if in <= 0 {
			t.Errorf("party %d: round mul0 received %d bytes", r.ID, in)
		}
	}
}

// p1xEditField rewrites one member of an object payload.
func p1xEditField(key string, val any) func(any) any {
	return func(d any) any {
		m := d.(map[string]any)
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		c[key] = val
		return c
	}
}

func p1xDealerAbort(t *testing.T, outs []MpcNodeOutput, dealer int) *MpcNetAbort {
	t.Helper()
	for _, o := range outs {
		var a *MpcNetAbort
		if o.Role == "party" && errors.As(o.Err, &a) && a.Kind == "malformed" && a.Blamed != nil && *a.Blamed == dealer {
			return a
		}
	}
	t.Fatal("no party reported the dealer's malformed prep")
	return nil
}

func TestP1xMpcDealerPrepRefusalsKeepTheirWording(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(any) any
		detail string
	}{
		{"total", p1xEditField("total", json.Number("1")), "bad prep size"},
		{"chunks", p1xEditField("chunks", json.Number("9")), "bad prep chunk count"},
	}
	for _, c := range cases {
		outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(31),
			Tamper: map[int]func(int, []byte) [][]byte{3: mpcKillRewrite("prep", -1, c.edit)}})
		mpcpAllAborted(t, outs)
		a := p1xDealerAbort(t, outs, 3)
		if want := mpcAbortF("malformed", mpcIntP(3), a.Reporter, c.detail, ""); a.Error() != want.Error() {
			t.Errorf("%s: got %q, want %q", c.name, a.Error(), want.Error())
		}
	}
}

// n=2 and Q=362 make the prep two chunks long.
func p1xChunkedRun(t *testing.T, hook func(int, []byte) [][]byte) []MpcNodeOutput {
	t.Helper()
	return mpcpRun(t, MpcLaunchOptions{N: 2, Q: 362, Vectors: mpcpVectors(2), DealerSeed: big.NewInt(23), RecvTimeout: 6 * time.Second,
		Tamper: map[int]func(int, []byte) [][]byte{2: hook}})
}

func TestP1xMpcMissingSecondPrepChunkAborts(t *testing.T) {
	drop := func(to int, raw []byte) [][]byte {
		if f := MpcParseFrame(raw[4:]); f != nil && f["rd"] == "prep.1" {
			return nil
		}
		return [][]byte{raw}
	}
	mpcpAllAborted(t, p1xChunkedRun(t, drop))
}

func TestP1xMpcMalformedSecondPrepChunkNamesTheDealer(t *testing.T) {
	outs := p1xChunkedRun(t, mpcKillRewrite("prep.1", -1, func(any) any { return []any{"zz"} }))
	mpcpAllAborted(t, outs)
	p1xDealerAbort(t, outs, 2)
}

// p1xFrame is the hex elements a party sent in a round to one peer.
func p1xFrame(t *testing.T, r *k14xRec, rd string, to int) []string {
	t.Helper()
	txt, ok := r.byTo[rd][to]
	if !ok {
		t.Fatalf("no %s frame to %d: %v", rd, to, r.byTo[rd])
	}
	var out []string
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func p1xSendRun(t *testing.T, beh string) *k14xRec {
	t.Helper()
	rec := newK14xRec()
	o := MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(13),
		Tamper: map[int]func(int, []byte) [][]byte{1: rec.hook}}
	if beh != "" {
		o.Behavior = map[int]string{1: beh}
		o.BehaviorRound = map[int]string{1: "mul0"}
	}
	mpcpRun(t, o)
	return rec
}

// p1xDiff checks that lied is honest with only element 0 replaced by want.
func p1xDiff(t *testing.T, what string, honest, lied []string, want string) {
	t.Helper()
	if len(honest) == 0 || len(honest) != len(lied) {
		t.Fatalf("%s: lengths %d and %d", what, len(honest), len(lied))
	}
	if lied[0] != want {
		t.Errorf("%s: element 0 is %q, want %q", what, lied[0], want)
	}
	for i := 1; i < len(honest); i++ {
		if lied[i] != honest[i] {
			t.Errorf("%s: element %d changed", what, i)
		}
	}
}

func TestP1xMpcEquivocationChangesOnlyTheFirstPeersFirstShare(t *testing.T) {
	honest := p1xSendRun(t, "")
	lie := p1xSendRun(t, "equivocate")
	h0, h2 := p1xFrame(t, honest, "mul0", 0), p1xFrame(t, honest, "mul0", 2)
	l0, l2 := p1xFrame(t, lie, "mul0", 0), p1xFrame(t, lie, "mul0", 2)
	v := MpcUnhx(h0[0])
	if v == nil {
		t.Fatalf("honest element 0 is not a field element: %q", h0[0])
	}
	p1xDiff(t, "first peer", h0, l0, MpcHx(MpcFAdd(v, big.NewInt(1))))
	p1xDiff(t, "second peer", h2, l2, h2[0])
}

func TestP1xMpcNoncanonicalShareIsTheFirstElement(t *testing.T) {
	honest := p1xSendRun(t, "")
	lie := p1xSendRun(t, "noncanonical")
	for _, to := range []int{0, 2} {
		p1xDiff(t, "peer "+strconv.Itoa(to), p1xFrame(t, honest, "mul0", to), p1xFrame(t, lie, "mul0", to), MpcHx(MpcPrime))
	}
}

// A dealer whose second partner product is wrong is caught even though the first partner's check is clean.
func TestP1xMpcSacrificeChecksEveryPartner(t *testing.T) {
	fault := &MpcDealerFault{PartnerCDelta: []*big.Int{nil, big.NewInt(1)}}
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(3), DealerFault: fault})
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "dealer", 3); !found {
		t.Fatalf("the dealer is blamed, others: %v", other)
	}
	if !mpcKillAnyContains(mpcKillMsgs(outs, -1), "(partner 1)") {
		t.Fatalf("the failing partner is named: %q", mpcKillMsgs(outs, -1))
	}
}

// A silent party is named at the round it stopped in, not at a later one.
func TestP1xMpcSilentPartyIsNamedAtItsRound(t *testing.T) {
	for _, rd := range []string{"coin1-c", "coin-c", "sig-c"} {
		outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(19), RecvTimeout: 3 * time.Second,
			Behavior: map[int]string{1: "silent"}, BehaviorRound: map[int]string{1: rd}})
		var named bool
		for _, o := range outs {
			if o.Role != "party" || o.ID == 1 {
				continue
			}
			if o.Result != nil || o.Err == nil {
				t.Fatalf("round %s: party %d must abort with no output: %+v %v", rd, o.ID, o.Result, o.Err)
			}
			if strings.Contains(o.Err.Error(), "no '"+rd+"' message from 1") {
				named = true
			}
		}
		if !named {
			t.Errorf("round %s: no honest party reports the missing '%s' message", rd, rd)
		}
	}
}

// A forensic deadline of 1 ms is a real deadline, not "unset".
func TestP1xMpcForensicDeadlineOfOneMillisecondIsKept(t *testing.T) {
	if got := k14xForensicD(t, 1); got != 1 {
		t.Fatalf("the committed forensic deadline is %v, want 1", got)
	}
}
