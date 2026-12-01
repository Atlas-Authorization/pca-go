package pca

// Kill tests (lane p1, round 4): the dealer's sends and their failures, the challenge stream's rejection rules, a parser that
// returns a plain error, the forensic path and its attribution, and the input-consistency check. They use the package-level
// seams of mpc_net_protocol.go, which are behaviour-preserving.

import (
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errP1xNetSend = errors.New("p1x send down")

type p1xNetCall struct {
	to      int
	rd      string
	payload any
}

func p1xNetSwapSend(t *testing.T, f func(m *MpcMesh, to int, rd string, payload any) error) {
	t.Helper()
	old := mpcDealerSend
	mpcDealerSend = f
	t.Cleanup(func() { mpcDealerSend = old })
}

func TestP1xMpcNetDealerReturnsAFailedPrepSend(t *testing.T) {
	p1xNetSwapSend(t, func(_ *MpcMesh, _ int, rd string, _ any) error {
		if rd == "prep" {
			return errP1xNetSend
		}
		return nil
	})
	err := MpcRunDealer(MpcDealerConfig{InsecureTrustedDealer: true, N: 2, Q: 3, Mesh: &MpcMesh{}, Seed: big.NewInt(7)})
	if !errors.Is(err, errP1xNetSend) {
		t.Fatalf("a failed prep send must be returned, got %v", err)
	}
}

// n=2 and Q=362 make the prep two chunks long; the second chunk to party 1 fails.
func TestP1xMpcNetDealerSendsTwoChunksAndReturnsAFailedChunkSend(t *testing.T) {
	var calls []p1xNetCall
	p1xNetSwapSend(t, func(_ *MpcMesh, to int, rd string, payload any) error {
		calls = append(calls, p1xNetCall{to, rd, payload})
		if to == 1 && rd == "prep.1" {
			return errP1xNetSend
		}
		return nil
	})
	err := MpcRunDealer(MpcDealerConfig{InsecureTrustedDealer: true, N: 2, Q: 362, Mesh: &MpcMesh{}, Seed: big.NewInt(7)})
	if !errors.Is(err, errP1xNetSend) {
		t.Fatalf("a failed chunk send must be returned, got %v", err)
	}
	want := []p1xNetCall{{0, "prep", nil}, {0, "prep.1", nil}, {1, "prep", nil}, {1, "prep.1", nil}}
	if len(calls) != len(want) {
		t.Fatalf("got %d sends, want %d", len(calls), len(want))
	}
	for i, w := range want {
		if calls[i].to != w.to || calls[i].rd != w.rd {
			t.Fatalf("send %d is %d/%s, want %d/%s", i, calls[i].to, calls[i].rd, w.to, w.rd)
		}
	}
	first, ok := calls[0].payload.(map[string]any)
	if !ok {
		t.Fatalf("the first payload is %T", calls[0].payload)
	}
	total, okT := first["total"].(int)
	chunks, okC := first["chunks"].(int)
	nums, okN := first["nums"].([]any)
	second, okS := calls[1].payload.([]any)
	if !okT || !okC || !okN || !okS {
		t.Fatalf("payload shapes: %t %t %t %t", okT, okC, okN, okS)
	}
	if total <= mpcPrepChunk || chunks != 2 || len(nums) != mpcPrepChunk || len(second) != total-mpcPrepChunk {
		t.Fatalf("total %d chunks %d first %d second %d", total, chunks, len(nums), len(second))
	}
	last, okL := calls[3].payload.([]any)
	if !okL || len(last) != len(second) {
		t.Fatalf("the last chunk has %d numbers, want %d", len(last), len(second))
	}
}

// A finished dealer finishes its mesh.
func TestP1xMpcNetDealerFinishesTheMesh(t *testing.T) {
	p1xNetSwapSend(t, func(*MpcMesh, int, string, any) error { return nil })
	m := &MpcMesh{}
	if err := MpcRunDealer(MpcDealerConfig{InsecureTrustedDealer: true, N: 2, Q: 3, Mesh: m, Seed: big.NewInt(7)}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	done := m.finished
	m.mu.Unlock()
	if !done {
		t.Fatal("the dealer must finish its mesh")
	}
}

func p1xNetPartyZeroPrep(t *testing.T, fault *int) []*big.Int {
	t.Helper()
	var got []any
	p1xNetSwapSend(t, func(_ *MpcMesh, to int, rd string, payload any) error {
		if rd == "prep" && to == 0 {
			if m, ok := payload.(map[string]any); ok {
				got, _ = m["nums"].([]any)
			}
		}
		return nil
	})
	if err := MpcRunDealer(MpcDealerConfig{InsecureTrustedDealer: true, N: 2, Q: 3, Mesh: &MpcMesh{}, Seed: big.NewInt(5), MacFaultAtInput: fault}); err != nil {
		t.Fatal(err)
	}
	out := make([]*big.Int, len(got))
	for i, s := range got {
		if out[i] = MpcUnhx(s); out[i] == nil {
			t.Fatalf("prep number %d is not a field element: %v", i, s)
		}
	}
	return out
}

// The test-only MAC fault adds exactly one to party 0's MAC share of the chosen input mask.
func TestP1xMpcNetDealerMacFaultAddsExactlyOne(t *testing.T) {
	honest := p1xNetPartyZeroPrep(t, nil)
	zero := 0
	faulty := p1xNetPartyZeroPrep(t, &zero)
	if len(honest) == 0 || len(honest) != len(faulty) {
		t.Fatalf("lengths %d and %d", len(honest), len(faulty))
	}
	changed, ones := 0, 0
	for i := range honest {
		d := MpcFSub(faulty[i], honest[i])
		if d.Sign() != 0 {
			changed++
			if d.Cmp(big.NewInt(1)) == 0 {
				ones++
			}
		}
	}
	if changed == 0 || ones == 0 {
		t.Fatalf("%d numbers changed, %d of them by exactly one", changed, ones)
	}
}

// The challenge stream skips 0, the prime and anything that masks to 0, and keeps 1.
func TestP1xMpcNetChallengeRejectsZeroAndTheModulus(t *testing.T) {
	old := mpcChallengeHash
	t.Cleanup(func() { mpcChallengeHash = old })
	run := func(seq []uint64) *big.Int {
		calls := 0
		mpcChallengeHash = func(...any) []byte {
			h := make([]byte, 32)
			binary.BigEndian.PutUint64(h[:8], seq[min(calls, len(seq)-1)])
			calls++
			return h
		}
		return mpcChallenge([]byte("seed"), "sac", 0)
	}
	if got := run([]uint64{0, mpcPrimeU64, uint64(1) << 62, 7}); got.Cmp(big.NewInt(7)) != 0 {
		t.Fatalf("0, the prime and a value masking to 0 are skipped, got %v", got)
	}
	if got := run([]uint64{1, 2}); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("1 is a valid challenge, got %v", got)
	}
}

// A parser that fails with a plain error is reported as a malformed message from that peer, with the round named.
func TestP1xMpcNetPlainParseErrorIsMalformed(t *testing.T) {
	old := mpcParseWrap
	mpcParseWrap = func(mpcParse) mpcParse {
		return func(int, any) (any, error) { return nil, errors.New("p1x parse boom") }
	}
	t.Cleanup(func() { mpcParseWrap = old })
	outs := mpcpRun(t, MpcLaunchOptions{N: 2, Q: 3, Vectors: mpcpVectors(2), DealerSeed: big.NewInt(3)})
	mpcpAllAborted(t, outs)
	for _, a := range mpcpFirstHandAbort(t, outs) {
		if a.Kind != "malformed" || a.Blamed == nil || *a.Blamed != 1-a.Reporter {
			t.Fatalf("want the other party blamed as malformed, got %v", a)
		}
		if !strings.Contains(a.Error(), "round 'coin1-c': p1x parse boom") {
			t.Fatalf("the round and the parser error are named, got %q", a.Error())
		}
	}
}

// A party takes its prep from the configured dealer node, not from node n.
func TestP1xMpcNetPartyReadsPrepFromTheConfiguredDealer(t *testing.T) {
	five := 5
	_, err := MpcRunParty(MpcPartyConfig{ID: 0, N: 2, Q: 3, Input: mpcpVectors(2)[0], Mesh: &MpcMesh{}, DealerID: &five,
		Offline: "trusted-dealer", InsecureTrustedDealer: true, SessionID: "s"})
	if err == nil || !strings.Contains(err.Error(), "no link to 5") {
		t.Fatalf("the prep is awaited from node 5, got %v", err)
	}
}

// A missing second prep chunk is awaited for the mesh's receive timeout, not a nanosecond.
func TestP1xMpcNetMissingChunkWaitsTheMeshTimeout(t *testing.T) {
	drop := func(to int, raw []byte) [][]byte {
		if f := MpcParseFrame(raw[4:]); f != nil && f["rd"] == "prep.1" {
			return nil
		}
		return [][]byte{raw}
	}
	outs := p1xChunkedRun(t, drop)
	mpcpAllAborted(t, outs)
	seen := false
	for _, a := range mpcpFirstHandAbort(t, outs) {
		if !strings.Contains(a.Error(), "'prep.1'") {
			continue
		}
		seen = true
		if !strings.Contains(a.Error(), "within 6000ms") {
			t.Errorf("the chunk is awaited for the 6 s receive timeout, got %q", a.Error())
		}
	}
	if !seen {
		t.Fatal("no party reported the missing prep.1 chunk")
	}
}

// The composed T is decoded from the T thermometer bits, whatever the other bits are.
func TestP1xMpcNetDecodesTFromItsOwnBits(t *testing.T) {
	vs := []MpcDecisionVector{{Allow: 1, T: 2, RQuant: 0}, {Allow: 1, T: 2, RQuant: 0}}
	want := MpcComposedDecision{Allow: 1, T: 2, RQuant: 0}
	for _, r := range mpcKillAllOK(t, mpcpRun(t, MpcLaunchOptions{N: 2, Q: 3, Vectors: vs, DealerSeed: big.NewInt(43)})) {
		if r.Composed != want {
			t.Fatalf("party %d: composed %+v, want %+v", r.ID, r.Composed, want)
		}
	}
}

// The party that lies about one MAC share still checks the honest parties' data and finds it consistent: it reports the dealer.
func TestP1xMpcNetMacLiarChecksTheOthersAgainstItsOwnKeys(t *testing.T) {
	outs := mpcbRun(t, "mac-lie", "mul1")
	for _, o := range outs {
		if o.Role != "party" || o.ID != 1 {
			continue
		}
		var a *MpcNetAbort
		if o.Result != nil || !errors.As(o.Err, &a) {
			t.Fatalf("the liar must abort: %+v %v", o.Result, o.Err)
		}
		if a.Kind != "dealer" {
			t.Fatalf("the liar's own check of the others passes, so it reports the dealer, got %v", a)
		}
		return
	}
	t.Fatal("no output from party 1")
}

// A silent party's own run ends with the silent-party error.
func TestP1xMpcNetSilentPartyReturnsItsOwnError(t *testing.T) {
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(19), RecvTimeout: 2 * time.Second,
		Behavior: map[int]string{1: "silent"}, BehaviorRound: map[int]string{1: "mul0"}})
	for _, o := range outs {
		if o.Role == "party" && o.ID == 1 {
			if o.Result != nil || !errors.Is(o.Err, ErrMpcSilentParty) {
				t.Fatalf("the silent party must end with ErrMpcSilentParty: %+v %v", o.Result, o.Err)
			}
			return
		}
	}
	t.Fatal("no output from party 1")
}

// A trusted-dealer run has no OT transcript to audit: a failed sacrifice goes straight to the dealer, whatever Forensics holds.
func TestP1xMpcNetTrustedDealerNeverDisclosesForensics(t *testing.T) {
	var called int32
	old := mpcPrepHook
	mpcPrepHook = func(p *MpcNetPrep) {
		p.Forensics = &MpcNetForensics{Disclose: func(int) []MpcSlotDisclosure {
			atomic.AddInt32(&called, 1)
			return nil
		}}
	}
	t.Cleanup(func() { mpcPrepHook = old })
	fault := &MpcDealerFault{PartnerCDelta: []*big.Int{nil, big.NewInt(1)}}
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(3), DealerFault: fault})
	mpcpAllAborted(t, outs)
	if n := atomic.LoadInt32(&called); n != 0 {
		t.Fatalf("a trusted-dealer party disclosed forensics %d times", n)
	}
	for _, a := range mpcpFirstHandAbort(t, outs) {
		if a.Kind != "dealer" || a.Blamed == nil || *a.Blamed != 3 || strings.Contains(a.Error(), "OT transcript audit") {
			t.Fatalf("want the dealer blamed with no audit note, got %v", a)
		}
	}
}

func p1xNetNoAttribution(t *testing.T) {
	t.Helper()
	old := mpcAuditFn
	mpcAuditFn = func(map[int][]MpcSlotDisclosure, []*big.Int) (*MpcAuditResult, error) { return &MpcAuditResult{}, nil }
	t.Cleanup(func() { mpcAuditFn = old })
}

// With no attribution, two parties still know the failure is the other one's; three parties name no one.
func TestP1xMpcNetUnattributedSacrificeBlamesOnlyInATwoPartyRun(t *testing.T) {
	p1xNetNoAttribution(t)
	for _, n := range []int{2, 3} {
		q := 3
		if n == 3 {
			q = 4
		}
		outs := mpcpRun(t, MpcLaunchOptions{N: n, Q: q, Vectors: mpcpVectors(n), Offline: "no-dealer", RecvTimeout: 120 * time.Second,
			Behavior: map[int]string{1: "offline-lie"}})
		mpcpAllAborted(t, outs)
		seen := 0
		for _, a := range mpcpFirstHandAbort(t, outs) {
			if a.Kind != "mac-check" {
				continue
			}
			seen++
			if n == 2 && (a.Blamed == nil || *a.Blamed != 1-a.Reporter) {
				t.Fatalf("n=2: party %d must blame the other party, got %v", a.Reporter, a)
			}
			if n == 3 && a.Blamed != nil {
				t.Fatalf("n=3: party %d must name no one, got %v", a.Reporter, a)
			}
		}
		if seen == 0 {
			t.Fatalf("n=%d: no party reported the failed sacrifice", n)
		}
	}
}

// p1xNetForensicDrop runs two no-dealer parties where party 1 lies offline and drops its own forensic commitment; it returns each
// party's error.
func p1xNetForensicDrop(t *testing.T, ms int) []error {
	t.Helper()
	const n = 2
	keys, certs := make([]string, n), make([]string, n)
	lns := make([]net.Listener, n)
	nodes := make([]MpcNodeAddr, n)
	for i := 0; i < n; i++ {
		var err error
		if keys[i], certs[i], err = MpcGenerateIdentity("mpc-node-"+strconv.Itoa(i), nil); err != nil {
			t.Fatal(err)
		}
		if lns[i], err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer lns[i].Close()
		nodes[i] = MpcNodeAddr{ID: i, Host: "127.0.0.1", Port: lns[i].Addr().(*net.TCPAddr).Port, CertPEM: certs[i]}
	}
	sid := "p1x-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	drop := func(to int, raw []byte) [][]byte {
		if f := MpcParseFrame(raw[4:]); f != nil && f["rd"] == "forensic-c" {
			return nil
		}
		return [][]byte{raw}
	}
	meshes := make([]*MpcMesh, n)
	for i := range meshes {
		cfg := MpcMeshConfig{SelfID: i, Nodes: nodes, KeyPEM: keys[i], CertPEM: certs[i], SessionID: sid, Listener: lns[i],
			ConnectTimeout: 120 * time.Second, RecvTimeout: 120 * time.Second}
		if i == 1 {
			cfg.Tamper, cfg.UnsafeTestHooks = drop, true
		}
		m, err := NewMpcMesh(cfg)
		if err != nil {
			t.Fatal(err)
		}
		meshes[i] = m
		defer m.Close()
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	vs := mpcpVectors(n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := meshes[i].Connect(); err != nil {
				errs[i] = err
				return
			}
			beh := ""
			if i == 1 {
				beh = "offline-lie"
			}
			_, errs[i] = MpcRunParty(MpcPartyConfig{ID: i, N: n, Q: 3, Input: vs[i], Mesh: meshes[i], Offline: "no-dealer", SessionID: sid,
				ForensicDeadlineMs: ms, Behavior: beh, UnsafeTestHooks: beh != ""})
		}()
	}
	wg.Wait()
	return errs
}

// A forensic exchange that fails is the party's error: it is not turned into an audit of one disclosure.
func TestP1xMpcNetForensicExchangeFailureIsReturned(t *testing.T) {
	errs := p1xNetForensicDrop(t, 1500)
	var a *MpcNetAbort
	if !errors.As(errs[0], &a) {
		t.Fatalf("party 0 must abort: %v", errs[0])
	}
	if a.Kind != "timeout" || !strings.Contains(a.Error(), "forensic-c") {
		t.Fatalf("party 0 must report the missing forensic commitment as a timeout, got %v", a)
	}
}

// The input-consistency check opens the mask plus a challenge-weighted sum of every input: the opened value is not the mask alone.
func TestP1xMpcNetInputCheckOpensTheInputsToo(t *testing.T) {
	var mu sync.Mutex
	maskSum := new(big.Int)
	old := mpcPrepHook
	mpcPrepHook = func(p *MpcNetPrep) {
		if p.CheckMask == nil {
			return
		}
		mu.Lock()
		maskSum = MpcFAdd(maskSum, p.CheckMask.V.X)
		mu.Unlock()
	}
	t.Cleanup(func() { mpcPrepHook = old })
	r0, r1 := newK14xRec(), newK14xRec()
	outs := mpcpRun(t, MpcLaunchOptions{N: 2, Q: 3, Vectors: mpcpVectors(2), Offline: "no-dealer", RecvTimeout: 120 * time.Second,
		Tamper: map[int]func(int, []byte) [][]byte{0: r0.hook, 1: r1.hook}})
	mpcKillAllOK(t, outs)
	a, b := p1xFrame(t, r0, "in-check", 1), p1xFrame(t, r1, "in-check", 0)
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("the in-check round opens one value, got %d and %d", len(a), len(b))
	}
	x, y := MpcUnhx(a[0]), MpcUnhx(b[0])
	if x == nil || y == nil {
		t.Fatalf("the opened shares are not field elements: %q %q", a[0], b[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if MpcFAdd(x, y).Cmp(maskSum) == 0 {
		t.Fatal("the opened value is the mask alone: the inputs were not folded in")
	}
}
