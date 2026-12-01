package pca

import (
	"crypto/ed25519"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
)

var (
	l12Seed = []byte("0123456789abcdef0123456789abcdef")
	l12Pub  = ed25519.NewKeyFromSeed(l12Seed).Public().(ed25519.PublicKey)
)

func l12Events() map[string]any {
	return map[string]any{SetEventTypes["grantRevoked"]: map[string]any{"grant_ref": "g"}}
}

func l12Set(t *testing.T, now int64) string {
	t.Helper()
	s, err := BuildSET(BuildSETArgs{Events: l12Events(), Issuer: "i", Audience: "a", Key: l12Seed, Now: now, Jti: "j1"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func l12RecvOpts(now float64) *ReceiveSETOptions {
	rs, _ := NewInMemorySetReplayStore(nil)
	return &ReceiveSETOptions{Issuer: []string{"i"}, Audience: []string{"a"}, ReplayStore: rs, State: NewRevocationState(), MaxAgeSec: 300, NowSec: &now}
}

func TestL12SigJSONShapes(t *testing.T) {
	ordered := sigObj{[]string{"b", "a"}, map[string]any{"a": true, "b": false}}
	for want, v := range map[string]any{
		`{"b":false,"a":true}`: ordered,
		`{"k":true}`:           map[string]bool{"k": true},
		`["a","b"]`:            []string{"a", "b"},
		"true":                 true,
		"false":                false,
		"null":                 math.NaN(),
	} {
		got, err := sigJSON(v)
		if err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if got, _ := sigJSON(math.Inf(1)); got != "null" {
		t.Fatalf("infinity %q", got)
	}
	bad := make(chan int)
	if _, err := sigJSON(sigObj{[]string{"a"}, map[string]any{"a": bad}}); err == nil {
		t.Fatal("an object member must propagate the error")
	}
	if _, err := sigJSON([]any{bad}); err == nil {
		t.Fatal("an array element must propagate the error")
	}
	if _, err := sigJSON(bad); err == nil || err.Error() != "not JSON-serializable: chan int" {
		t.Fatalf("got %v", err)
	}
}

func TestL12BuildSETRefusals(t *testing.T) {
	a := BuildSETArgs{Events: l12Events(), Issuer: "i", Audience: "a", Key: make([]byte, 16)}
	s, err := BuildSET(a)
	if s != "" || err == nil || err.Error() != "buildSET: the signing key must be a 32-byte Ed25519 seed" {
		t.Fatalf("short key: %q %v", s, err)
	}
	a.Key, a.Audience = l12Seed, make(chan int)
	if s, err := BuildSET(a); s != "" || err == nil {
		t.Fatalf("unserializable claim: %q %v", s, err)
	}
}

func TestL12VerifySETOptions(t *testing.T) {
	set := l12Set(t, 0)
	p, err := VerifySET(set, l12Pub, nil)
	if err != nil || p.Iss != "i" || p.Jti != "j1" {
		t.Fatalf("nil options: %v %v", p, err)
	}
	if _, err := VerifySET(set, l12Pub[:31], nil); err == nil || err.Error() != "verifySET: the verification key must be a 32-byte Ed25519 public key" {
		t.Fatalf("short key: %v", err)
	}
	if _, err := VerifySET(set, l12Pub, &VerifySETOptions{ClockTolerance: "bogus"}); err == nil || err.Error() != "Invalid time period format" {
		t.Fatalf("tolerance: %v", err)
	}
}

func TestL12ReceiveSETGates(t *testing.T) {
	big := strings.Repeat("a", 16385)
	if r := ReceiveSET(big, l12Pub, l12RecvOpts(1e9)); r.Code != "oversize" {
		t.Fatalf("16385 units: %v", r)
	}
	if r := ReceiveSET(big[:16384], l12Pub, l12RecvOpts(1e9)); r.Code != "malformed" {
		t.Fatalf("16384 units: %v", r)
	}
	const refuse = "nowSec is not a representable time"
	if r := ReceiveSET(l12Set(t, 8645000000000), l12Pub, l12RecvOpts(8.645e12)); r.Reason != refuse {
		t.Fatalf("beyond the Date range: %v", r)
	}
	if r := ReceiveSET(l12Set(t, 8635000000000-5), l12Pub, l12RecvOpts(8.635e12)); r.Reason == refuse {
		t.Fatalf("inside the Date range: %v", r)
	}
	pl := `{"events":{"` + SetEventTypes["grantRevoked"] + `":{"grant_ref":"g"}},"iss":"i","jti":"j2","aud":"a"}`
	noIat, err := SignCompactEdDSA(rawJSON(`{"alg":"EdDSA","typ":"secevent+jwt"}`), rawJSON(pl), l12Seed)
	if err != nil {
		t.Fatal(err)
	}
	if r := ReceiveSET(noIat, l12Pub, l12RecvOpts(1e9)); r.Code != "iat_missing" {
		t.Fatalf("no iat: %v", r)
	}
}

type l12Call struct {
	jti      string
	exp, now float64
}

type l12Log struct {
	mu     sync.Mutex
	calls  []l12Call
	stores int
	n      int
	errOn  string
	errNth int
}

type l12Store struct {
	log   *l12Log
	inner *InMemorySetReplayStore
}

func (s *l12Store) AddIfAbsent(jti string, exp, now float64) (bool, error) {
	s.log.mu.Lock()
	s.log.calls = append(s.log.calls, l12Call{jti, exp, now})
	s.log.n++
	fail := (s.log.errOn != "" && jti == s.log.errOn) || s.log.n == s.log.errNth
	s.log.mu.Unlock()
	if fail {
		return false, errors.New("boom")
	}
	return s.inner.AddIfAbsent(jti, exp, now)
}

func (l *l12Log) newStore() SetReplayStore {
	l.stores++
	in, _ := NewInMemorySetReplayStore(nil)
	return &l12Store{l, in}
}

func TestL12ReplayConformanceCalls(t *testing.T) {
	l := &l12Log{}
	fails, err := RunSetReplayStoreConformance(l.newStore)
	if err != nil || len(fails) != 0 {
		t.Fatalf("a conformant store: %v %v", fails, err)
	}
	want := []l12Call{{"a", 200, 100}, {"a", 200, 101}, {"b", 200, 101}, {"a", 200, 199}, {"c", 200, 100}, {"c", 400, 200}}
	if len(l.calls) != 22 {
		t.Fatalf("%d calls", len(l.calls))
	}
	for i, c := range l.calls {
		if i < 6 && c != want[i] {
			t.Fatalf("call %d: %v", i, c)
		}
		if i >= 6 && c != (l12Call{"race", 200, 100}) {
			t.Fatalf("call %d: %v", i, c)
		}
	}
}

func TestL12ReplayConformanceStoreErrors(t *testing.T) {
	l := &l12Log{errNth: 1}
	if fails, err := RunSetReplayStoreConformance(l.newStore); err == nil || fails != nil {
		t.Fatalf("first-call error: %v %v", fails, err)
	}
	if l.stores != 1 {
		t.Fatalf("stopped after the first block: %d stores", l.stores)
	}
	l = &l12Log{errOn: "race"}
	if fails, err := RunSetReplayStoreConformance(l.newStore); err == nil || fails != nil {
		t.Fatalf("race error: %v %v", fails, err)
	}
}

func l12Grant(ref string, ts float64) *ParsedSET {
	ev := map[string]any{"grant_ref": ref}
	if ts != 0 {
		ev["event_timestamp"] = ts
	}
	return &ParsedSET{Events: map[string]any{SetEventTypes["grantRevoked"]: ev}}
}

func TestL12ApplyAndStreamProcessor(t *testing.T) {
	st := NewRevocationState()
	if out, err := ApplySET(st, nil); out != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'events')" {
		t.Fatalf("nil set: %v %v", out, err)
	}
	if out, err := ApplySET(st, &ParsedSET{}); out != nil || err == nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Fatalf("no events: %v %v", out, err)
	}
	out, err := StreamProcessor([]*ParsedSET{l12Grant("g1", 0.5), l12Grant("g2", 0)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g := out.RevokedGrants(); len(g) != 2 || g[0][0] != "g2" || g[1][0] != "g1" {
		t.Fatalf("a set without a timestamp sorts first: %v", g)
	}
	st = NewRevocationState()
	if out, err := StreamProcessor([]*ParsedSET{l12Grant("g3", 0), nil}, st); out != nil || err == nil {
		t.Fatalf("nil among two: %v %v", out, err)
	}
	if g := st.RevokedGrants(); len(g) != 0 {
		t.Fatalf("nothing is applied before the error: %v", g)
	}
}

func TestL12RevocationReasonAndSnapshot(t *testing.T) {
	const closed = "revocation check error (fail closed)"
	pc := map[string]any{"grant_ref": "g1"}
	if got := revocationReason(nil, pc, nil, leafHolderAgent); got != closed {
		t.Fatalf("nil state: %q", got)
	}
	st := NewRevocationState()
	if _, err := ApplySET(st, l12Grant("g1", 5)); err != nil {
		t.Fatal(err)
	}
	if got := revocationReason(st, pc, nil, leafHolderAgent); got != "grant revoked by signal" {
		t.Fatalf("revoked: %q", got)
	}
	if !st.mu.TryLock() {
		t.Fatal("the read lock must be released")
	}
	st.mu.Unlock()
	if h, err := CreateRevocationHook(nil, nil); h != nil || err == nil {
		t.Fatalf("nil state: %v %v", h != nil, err)
	}
	for _, snap := range []any{map[string]any{"v": 2.0}, "x"} {
		if _, err := RestoreRevocationState(snap, nil); err == nil {
			t.Fatalf("snapshot %v must be refused", snap)
		}
	}
}
