package pca

// Behaviour tests for the networked protocol driver: the pure helpers (abort reason, hash separators, challenge stream, vector
// validation), honest runs at the edges (default Q, several prep chunks, bytes accounting), the abort messages of the test-only
// misbehaviours (which opened index and which MAC key are named), rewritten frames from a malicious sender and a party that goes
// silent in each round.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMpcProtoKillAbortReasonIsKept(t *testing.T) {
	a := mpcAbortF("mac-check", nil, 0, "d", "why")
	if a.Reason == nil || *a.Reason != "why" {
		t.Fatalf("an explicit reason is kept, got %v", a.Reason)
	}
	b := mpcAbortF("mac-check", nil, 0, "d", "")
	if b.Reason == nil || *b.Reason == "why" || *b.Reason == "" {
		t.Fatalf("no reason gives the default text, got %v", b.Reason)
	}
}

func TestMpcProtoKillShaSeparatesParts(t *testing.T) {
	want := sha256.Sum256([]byte("a\x00bc\x00"))
	if got := mpcSha("a", "bc"); string(got) != string(want[:]) {
		t.Fatalf("every part is followed by a zero byte")
	}
	if string(mpcSha("a", "bc")) == string(mpcSha("ab", "c")) {
		t.Fatal("different splits of the same text must hash differently")
	}
}

func TestMpcProtoKillChallengeVectors(t *testing.T) {
	d := sha256.Sum256([]byte("lane8-seed"))
	cases := []struct {
		label string
		j     int
		want  string
	}{
		{"sac", 0, "22889978468024431"},
		{"sac", 1, "1212041205126932641"},
		{"sac", 2, "567987480768281640"},
		{"sac", 4, "1245079596053307605"},
		{"mac0", 1, "1292234826656688760"},
		{"mac0", 4, "2207299684731271496"},
	}
	for _, c := range cases {
		if got := mpcChallenge(d[:], c.label, c.j).String(); got != c.want {
			t.Fatalf("challenge %s:%d = %s, want %s", c.label, c.j, got, c.want)
		}
	}
}

func TestMpcProtoKillInvalidDecisionVectors(t *testing.T) {
	cases := []MpcDecisionVector{
		{Allow: 2, T: 1, RQuant: 0},
		{Allow: -1, T: 1, RQuant: 0},
		{Allow: 1, T: 0, RQuant: 0},
		{Allow: 1, T: 4, RQuant: 0},
		{Allow: 1, T: 1, RQuant: -1},
		{Allow: 1, T: 1, RQuant: 5},
	}
	for _, v := range cases {
		_, err := MpcRunParty(MpcPartyConfig{ID: 0, N: 1, Q: 4, Input: v, SessionID: "s"})
		if err == nil || !strings.Contains(err.Error(), "invalid decision vector") {
			t.Fatalf("%+v must be refused as an invalid decision vector, got %v", v, err)
		}
	}
}

func TestMpcProtoKillDealerRefusesNoParties(t *testing.T) {
	if err := MpcRunDealer(MpcDealerConfig{InsecureTrustedDealer: true, N: 0, Q: 4}); err == nil {
		t.Fatal("a dealer for no parties is refused")
	}
}

func mpcKillAllOK(t *testing.T, outs []MpcNodeOutput) []*MpcPartyResult {
	t.Helper()
	var rs []*MpcPartyResult
	for _, o := range outs {
		if o.Err != nil {
			t.Fatalf("node %d (%s): %v", o.ID, o.Role, o.Err)
		}
		if o.Role == "party" {
			rs = append(rs, o.Result)
		}
	}
	return rs
}

func TestMpcProtoKillDefaultQ(t *testing.T) {
	vs := mpcpVectors(2)
	want, err := MpcComposeClear(vs, MpcDefaultQ)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range mpcKillAllOK(t, mpcpRun(t, MpcLaunchOptions{N: 2, Q: 0, Vectors: vs, DealerSeed: big.NewInt(11), RecvTimeout: 120 * time.Second})) {
		if r.Q != MpcDefaultQ || r.Composed != want {
			t.Fatalf("party %d: Q=%d composed %+v, want Q=%d %+v", r.ID, r.Q, r.Composed, MpcDefaultQ, want)
		}
	}
}

func TestMpcProtoKillMacFaultOutOfRangeIsHarmless(t *testing.T) {
	vs := mpcpVectors(3)
	want, err := MpcComposeClear(vs, 4)
	if err != nil {
		t.Fatal(err)
	}
	far := 1000000
	for _, r := range mpcKillAllOK(t, mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: vs, DealerSeed: big.NewInt(5), MacFaultAtInput: &far})) {
		if r.Composed != want {
			t.Fatalf("party %d: composed %+v, want %+v", r.ID, r.Composed, want)
		}
	}
}

func TestMpcProtoKillPrepSplitsIntoChunks(t *testing.T) {
	// n=2 and Q=362 give 7+82*366 = 30019 prep numbers per party: two chunks of at most 30000
	vs := mpcpVectors(2)
	want, err := MpcComposeClear(vs, 362)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range mpcKillAllOK(t, mpcpRun(t, MpcLaunchOptions{N: 2, Q: 362, Vectors: vs, DealerSeed: big.NewInt(23), RecvTimeout: 180 * time.Second})) {
		if r.Composed != want {
			t.Fatalf("party %d: composed %+v, want %+v", r.ID, r.Composed, want)
		}
	}
}

func TestMpcProtoKillRoundBytesOut(t *testing.T) {
	rs := mpcKillAllOK(t, mpcpRun(t, MpcLaunchOptions{N: 2, Q: 4, Vectors: mpcpVectors(2), DealerSeed: big.NewInt(29)}))
	out := func(r *MpcPartyResult, rd string) int {
		for _, s := range r.Rounds {
			if s.Rd == rd {
				return s.BytesOut
			}
		}
		t.Fatalf("no round %s", rd)
		return 0
	}
	for _, r := range rs {
		for _, rd := range []string{"mul0", "out", "coin-c", "sig-c", "digest"} {
			if out(r, rd) <= 0 {
				t.Fatalf("party %d round %s sent %d bytes", r.ID, rd, out(r, rd))
			}
		}
		// both rounds send one 64-hex string to the one peer: the sizes agree up to the round name and sequence number
		if d := out(r, "digest") - out(r, "sig-c"); d < -64 || d > 64 {
			t.Fatalf("party %d: digest round %d bytes vs sig-c round %d bytes", r.ID, out(r, "digest"), out(r, "sig-c"))
		}
	}
}

func mpcKillMsgs(outs []MpcNodeOutput, culprit int) []string {
	var ms []string
	for _, o := range outs {
		var a *MpcNetAbort
		if o.Role == "party" && o.ID != culprit && errors.As(o.Err, &a) && a.Kind != "peer-abort" {
			ms = append(ms, a.Error())
		}
	}
	return ms
}

func mpcKillAnyContains(ms []string, sub string) bool {
	for _, m := range ms {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

func TestMpcProtoKillLieNamesRoundAndIndex(t *testing.T) {
	for _, kind := range []string{"open-lie", "bad-tag", "equivocate"} {
		outs := mpcbRun(t, kind, "mul0")
		mpcbAborted(t, outs)
		if ms := mpcKillMsgs(outs, 1); !mpcKillAnyContains(ms, "in round 'mul0' (index 0)") {
			t.Fatalf("%s: the failed pairwise MAC names round mul0 and index 0, got %q", kind, ms)
		}
	}
}

func TestMpcProtoKillMacLieNamesKeyZeroAndOnlyTheLiar(t *testing.T) {
	outs := mpcbRun(t, "mac-lie", "mul1")
	mpcbCulprit(t, outs, 1, "mac-check")
	if ms := mpcKillMsgs(outs, 1); !mpcKillAnyContains(ms, "MAC share (key 0)") {
		t.Fatalf("the lie sits in MAC key 0, got %q", ms)
	}
}

func TestMpcProtoKillSigmaLieNamesTheResidual(t *testing.T) {
	outs := mpcbRun(t, "sigma-lie", "")
	mpcbCulprit(t, outs, 1, "mac-check")
	if ms := mpcKillMsgs(outs, 1); !mpcKillAnyContains(ms, "opened MAC residual (key 0)") {
		t.Fatalf("the residual of key 0 is the one that is off, got %q", ms)
	}
}

// mpcKillRewrite is a malicious sender that replaces the payload of every frame of round rd (to one peer, or to all when onlyTo < 0).
func mpcKillRewrite(rd string, onlyTo int, edit func(d any) any) func(int, []byte) [][]byte {
	return func(to int, raw []byte) [][]byte {
		f := MpcParseFrame(raw[4:])
		if f == nil || f["rd"] != rd || (onlyTo >= 0 && to != onlyTo) {
			return [][]byte{raw}
		}
		out, err := MpcEncodeFrame(f["v"], f["ty"].(string), f["sid"].(string), f["seq"], rd, edit(f["d"]))
		if err != nil {
			return [][]byte{raw}
		}
		return [][]byte{out}
	}
}

func mpcKillAborts(t *testing.T, outs []MpcNodeOutput, kind string, blamed int) (found bool, other []string) {
	t.Helper()
	for _, o := range outs {
		var a *MpcNetAbort
		if o.Role == "party" && errors.As(o.Err, &a) && a.Kind != "peer-abort" {
			if a.Kind == kind && a.Blamed != nil && *a.Blamed == blamed {
				found = true
			} else {
				other = append(other, a.Kind)
			}
		}
	}
	return
}

func TestMpcProtoKillRewrittenFrames(t *testing.T) {
	run := func(tamper map[int]func(int, []byte) [][]byte, beh map[int]string) []MpcNodeOutput {
		return mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(17), Tamper: tamper, Behavior: beh})
	}
	// a digest that is not 64 hex characters is malformed, not an equivocation
	outs := run(map[int]func(int, []byte) [][]byte{1: mpcKillRewrite("digest", -1, func(any) any { return "zz" })}, nil)
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "malformed", 1); !found {
		t.Fatalf("a malformed digest names its sender as malformed, others: %v", other)
	}
	// a well-formed but different digest is an equivocation
	outs = run(map[int]func(int, []byte) [][]byte{1: mpcKillRewrite("digest", -1, func(any) any { return strings.Repeat("0", 64) })}, nil)
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "equivocation", 1); !found {
		t.Fatalf("a different digest is an equivocation by its sender, others: %v", other)
	}
	// a coin seed opening that is not 64 hex characters is malformed, not a commitment mismatch
	outs = run(map[int]func(int, []byte) [][]byte{1: mpcKillRewrite("coin1-o", -1, func(any) any { return "zz" })}, nil)
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "malformed", 1); !found {
		t.Fatalf("a malformed seed opening names its sender as malformed, others: %v", other)
	}
	// a blame message with a malformed array is malformed
	outs = run(map[int]func(int, []byte) [][]byte{1: mpcKillRewrite("blame", -1, func(any) any { return map[string]any{"g": []any{"zz"}} })}, map[int]string{1: "sigma-lie"})
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "malformed", 1); !found {
		t.Fatalf("a malformed blame array names its sender as malformed, others: %v", other)
	}
}

func TestMpcProtoKillDealerWrongPrepSize(t *testing.T) {
	grow := func(d any) any {
		m := d.(map[string]any)
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		total, _ := jsNum(m["total"])
		c["total"] = json.Number(strconv.Itoa(int(total) + 1))
		return c
	}
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(31),
		Tamper: map[int]func(int, []byte) [][]byte{3: mpcKillRewrite("prep", -1, grow)}})
	mpcpAllAborted(t, outs)
	if found, other := mpcKillAborts(t, outs, "malformed", 3); !found {
		t.Fatalf("a wrong prep size names the dealer as malformed, others: %v", other)
	}
}

func TestMpcProtoKillSilentPartyEndsEveryRound(t *testing.T) {
	for _, rd := range []string{"coin1-c", "coin1-o", "sac-rho", "sac-tau", "inputs", "mul0.t", "out", "coin-c", "sig-o", "digest"} {
		outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(19), RecvTimeout: 3 * time.Second,
			Behavior: map[int]string{1: "silent"}, BehaviorRound: map[int]string{1: rd}})
		for _, o := range outs {
			if o.Role != "party" || o.ID == 1 {
				continue
			}
			if o.Result != nil || o.Err == nil {
				t.Fatalf("round %s: party %d must abort with no output: %+v %v", rd, o.ID, o.Result, o.Err)
			}
		}
	}
}

func TestMpcProtoKillSilentPartyInBlameRound(t *testing.T) {
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(37), RecvTimeout: 3 * time.Second,
		Behavior: map[int]string{1: "sigma-lie", 2: "silent"}, BehaviorRound: map[int]string{2: "blame"}})
	for _, o := range outs {
		if o.Role == "party" && o.ID == 0 && (o.Result != nil || o.Err == nil) {
			t.Fatalf("party 0 must abort with no output when a peer goes silent in the blame round: %+v %v", o.Result, o.Err)
		}
	}
}
