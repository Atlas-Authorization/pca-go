package pca

// Kill tests (lane k14): the transcript digest is the hash of the broadcast rounds, the equivocating test behaviour lies to the
// first other party only, a trusted dealer's inconsistent MAC share is named as the dealer's, a one-party run has no sacrifice,
// and the forensic deadline the party was configured with is the one it commits to.

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// k14xRec records, per round, the canonical text of the first frame its party sends for that round (and, optionally, per recipient).
type k14xRec struct {
	mu   sync.Mutex
	rds  []string
	txt  map[string]string
	byTo map[string]map[int]string
}

func newK14xRec() *k14xRec {
	return &k14xRec{txt: map[string]string{}, byTo: map[string]map[int]string{}}
}

func (r *k14xRec) hook(to int, raw []byte) [][]byte {
	f := MpcParseFrame(raw[4:])
	if f == nil {
		return [][]byte{raw}
	}
	rd, _ := f["rd"].(string)
	s, err := MpcStringify(f["d"])
	if rd == "" || err != nil {
		return [][]byte{raw}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, seen := r.txt[rd]; !seen {
		r.rds = append(r.rds, rd)
		r.txt[rd] = s
	}
	if r.byTo[rd] == nil {
		r.byTo[rd] = map[int]string{}
	}
	if _, seen := r.byTo[rd][to]; !seen {
		r.byTo[rd][to] = s
	}
	return [][]byte{raw}
}

// The reported transcript digest is sha256 over every hashed round: the round name, then "|p:" and party p's broadcast for each party.
func TestK14xMpcTranscriptDigestIsTheHashOfTheBroadcasts(t *testing.T) {
	r0, r1 := newK14xRec(), newK14xRec()
	outs := mpcpRun(t, MpcLaunchOptions{N: 2, Q: 3, Vectors: mpcpVectors(2), DealerSeed: big.NewInt(29),
		Tamper: map[int]func(int, []byte) [][]byte{0: r0.hook, 1: r1.hook}})
	rs := mpcKillAllOK(t, outs)
	h := sha256.New()
	hashedRounds := 0
	for _, rd := range r0.rds {
		if rd == "digest" {
			break
		}
		if strings.HasSuffix(rd, ".t") {
			continue
		}
		hashedRounds++
		h.Write([]byte(rd))
		for p, rec := range []*k14xRec{r0, r1} {
			h.Write([]byte("|" + strconv.Itoa(p) + ":"))
			h.Write([]byte(rec.txt[rd]))
		}
	}
	if hashedRounds == 0 {
		t.Fatal("no hashed round was recorded")
	}
	want := hex.EncodeToString(h.Sum(nil))
	if len(rs) != 2 {
		t.Fatalf("want 2 party results, got %d", len(rs))
	}
	for _, r := range rs {
		if r.TranscriptDigest != want {
			t.Fatalf("party %d digest %s, want %s", r.ID, r.TranscriptDigest, want)
		}
	}
}

// "equivocate" sends a different value share to the first other party only; every other party is sent the honest one.
func TestK14xMpcEquivocateLiesToTheFirstPeerOnly(t *testing.T) {
	rec := newK14xRec()
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(13),
		Behavior: map[int]string{1: "equivocate"}, BehaviorRound: map[int]string{1: "mul0"},
		Tamper: map[int]func(int, []byte) [][]byte{1: rec.hook}})
	mpcpAllAborted(t, outs)
	to0, ok0 := rec.byTo["mul0"][0]
	to2, ok2 := rec.byTo["mul0"][2]
	if !ok0 || !ok2 {
		t.Fatalf("the liar must have sent mul0 to both peers: %v", rec.byTo["mul0"])
	}
	if to0 == to2 {
		t.Fatalf("the first peer and the second peer were sent the same mul0 shares: %s", to0)
	}
}

// A trusted dealer's MAC share that fails its own mask is the dealer's fault: every party's shares verify under their pairwise
// tags, so no party is blamed and every first-hand abort names the dealer.
func TestK14xMpcDealerMacFaultNamesTheDealer(t *testing.T) {
	zero := 0
	outs := mpcpRun(t, MpcLaunchOptions{N: 3, Q: 4, Vectors: mpcpVectors(3), DealerSeed: big.NewInt(5), MacFaultAtInput: &zero})
	mpcpAllAborted(t, outs)
	for _, a := range mpcpFirstHandAbort(t, outs) {
		if a.Kind != "dealer" || a.Blamed == nil || *a.Blamed != 3 {
			t.Fatalf("want the dealer (3) blamed, got %v", a)
		}
	}
}

// With one party there are no triples, so no coin flip and no sacrifice round runs.
func TestK14xMpcOnePartyRunsNoSacrifice(t *testing.T) {
	outs := mpcpRun(t, MpcLaunchOptions{N: 1, Q: 4, Vectors: mpcpVectors(1), DealerSeed: big.NewInt(3)})
	rs := mpcKillAllOK(t, outs)
	if len(rs) != 1 {
		t.Fatalf("want 1 party result, got %d", len(rs))
	}
	for _, st := range rs[0].Rounds {
		if strings.HasPrefix(st.Rd, "coin1") || strings.HasPrefix(st.Rd, "sac") {
			t.Fatalf("a one-party run must not run round %s", st.Rd)
		}
	}
}

// k14xForensicD runs two no-dealer parties (party 1 lies in the offline phase) with the given forensic deadline and returns the
// deadline party 0 committed to in its forensic-c frame (-1 when it never sent one).
func k14xForensicD(t *testing.T, ms int) float64 {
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
	sid := "k14x-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var mu sync.Mutex
	got := float64(-1)
	tamper := func(to int, raw []byte) [][]byte {
		if f := MpcParseFrame(raw[4:]); f != nil && f["rd"] == "forensic-c" {
			if o, ok := f["d"].(map[string]any); ok {
				if d, ok := jsNum(o["d"]); ok {
					mu.Lock()
					got = d
					mu.Unlock()
				}
			}
		}
		return [][]byte{raw}
	}
	meshes := make([]*MpcMesh, n)
	for i := range meshes {
		cfg := MpcMeshConfig{SelfID: i, Nodes: nodes, KeyPEM: keys[i], CertPEM: certs[i], SessionID: sid, Listener: lns[i],
			ConnectTimeout: 120 * time.Second, RecvTimeout: 120 * time.Second}
		if i == 0 {
			cfg.Tamper, cfg.UnsafeTestHooks = tamper, true
		}
		m, err := NewMpcMesh(cfg)
		if err != nil {
			t.Fatal(err)
		}
		meshes[i] = m
		defer m.Close()
	}
	var wg sync.WaitGroup
	vs := mpcpVectors(n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := meshes[i].Connect(); err != nil {
				return
			}
			beh := ""
			if i == 1 {
				beh = "offline-lie"
			}
			_, _ = MpcRunParty(MpcPartyConfig{ID: i, N: n, Q: 3, Input: vs[i], Mesh: meshes[i], Offline: "no-dealer", SessionID: sid,
				ForensicDeadlineMs: ms, Behavior: beh, UnsafeTestHooks: beh != ""})
		}()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return got
}

// The forensic deadline a party is configured with is the one it commits to; zero means the default.
func TestK14xMpcForensicDeadlineIsTheConfiguredOne(t *testing.T) {
	if got := k14xForensicD(t, 4321); got != 4321 {
		t.Fatalf("the committed forensic deadline is %v, want 4321", got)
	}
	if got := k14xForensicD(t, 0); got != float64(MpcDefaultForensicDeadlineMs) {
		t.Fatalf("an unset forensic deadline commits to %v, want the default %d", got, MpcDefaultForensicDeadlineMs)
	}
}
