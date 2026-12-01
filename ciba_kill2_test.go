package pca

import (
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

type n1zFlakyStore struct {
	inner   ApprovalStore
	failCas int
}

func (s *n1zFlakyStore) Get(k string) (*ApprovalVersioned, error) { return s.inner.Get(k) }

func (s *n1zFlakyStore) Cas(k string, exp int, v any) (bool, error) {
	if s.failCas > 0 {
		s.failCas--
		return false, nil
	}
	return s.inner.Cas(k, exp, v)
}

func TestN1zCibaTextAndNumberHelpers(t *testing.T) {
	if !cibaForged("BECAUSE YOU ASKED") || !cibaForged("because you asked") || cibaForged("because you") {
		t.Fatal("the forged-phrase check is case-insensitive over ASCII")
	}
	if !cibaSafePositive(1) {
		t.Fatal("1 is a safe positive integer")
	}
	for _, s := range []string{" x", "x ", ""} {
		if got, err := cibaPayeeText(s); err == nil || got != "" {
			t.Errorf("payee %q: %q %v", s, got, err)
		}
	}
	for _, s := range []string{"a\tb", "a\rb", "a\nb", "a‮b"} {
		if got, err := cibaPayeeText(s); err == nil || got != "" {
			t.Errorf("payee %q must be refused: %q %v", s, got, err)
		}
	}
	if got := CibaASCIIForm("ü ABC"); got != "xn--tda ABC" {
		t.Errorf("a printable word is kept as written: %q", got)
	}
}

func TestN1zCibaBindingMessageGoalCommitAndRoom(t *testing.T) {
	su := l7xStepUp()
	delete(su, "goal")
	su["goalCommit"] = "abcdefghijklmnopqrstuvwxyz"
	head := "Approve pay on acct"
	prefix := " — because you asked your agent to '"
	got, err := cibaBindingMessage(su, "your agent", math.Inf(1))
	if err != nil || got != head+prefix+"goal abcdefghij…'" {
		t.Fatalf("a goalCommit shows its first 10 units: %q %v", got, err)
	}
	su = l7xStepUp()
	su["goal"] = "abcdefghijklmnopqrst"
	base := float64(utf8.RuneCountInString(head+prefix) + 1)
	got, err = cibaBindingMessage(su, "your agent", base+8)
	if err != nil || got != head+prefix+"abcdefg…'" {
		t.Fatalf("a room of exactly 8 clips the goal: %q %v", got, err)
	}
	got, err = cibaBindingMessage(su, "your agent", base+7)
	if err != nil || got != head {
		t.Fatalf("a room under 8 drops the goal: %q %v", got, err)
	}
	su = l7xStepUp()
	delete(su, "goal")
	if _, err := cibaBindingMessage(su, "your agent", math.Inf(1)); err == nil || !strings.Contains(err.Error(), "goalCommit is missing") {
		t.Fatalf("no goal and no payee: %v", err)
	}
}

func TestN1zCibaCompactBindingMessage(t *testing.T) {
	su := l7xStepUp()
	su["verb"] = "a--b"
	if got, err := cibaCompactBindingMessage(su, 50); err != nil || got != "Approve-a-b-acct" {
		t.Fatalf("repeated dashes collapse: %q %v", got, err)
	}
	su = l7xStepUp()
	su["verb"] = "/"
	if got, err := cibaCompactBindingMessage(su, 50); err == nil || got != "" {
		t.Fatalf("a verb with no token characters is refused: %q %v", got, err)
	}
}

func TestN1zCibaRenderBinding(t *testing.T) {
	def, _ := HashCanonical("def")
	render := map[string]any{"v": 1.0, "kind": "pca-approval-render", "verb": "pay", "def_digest": def, "unreviewed": false, "fields": []any{}}
	rd, err := ApprovalRenderDigest(render)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := HashCanonical("other")
	su := l7xStepUp()
	su["render"], su["renderDigest"] = render, rd
	req, err := ToCibaAuthRequest(su, CibaRequestOptions{})
	if err != nil || req.RenderDigest != rd || len(req.AuthorizationDetails) != 1 || req.AuthorizationDetails[0].RenderDigest != rd {
		t.Fatalf("a matching render commits: %+v %v", req, err)
	}
	for name, kv := range map[string]map[string]any{
		"wrong digest":       {"render": render, "renderDigest": other},
		"render only":        {"render": render},
		"digest only":        {"renderDigest": rd},
		"non-string digest":  {"render": render, "renderDigest": 123.0},
		"invalid render":     {"render": "bad", "renderDigest": ""},
		"invalid and number": {"render": "bad", "renderDigest": 123.0},
	} {
		su := l7xStepUp()
		for k, v := range kv {
			su[k] = v
		}
		if _, err := ToCibaAuthRequest(su, CibaRequestOptions{}); err == nil || !strings.Contains(err.Error(), "do not agree") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestN1zCibaTokenStepPollBoundary(t *testing.T) {
	last := 1000.0
	r := &cibaRec{Interval: 5, LastPollAt: &last}
	out := cibaTokenStep(r, last+5000, func(*cibaRec, float64) string { return "pending" })
	if out.Error != "authorization_pending" || r.Interval != 5 {
		t.Fatalf("a poll exactly one interval later is on time: %+v", out)
	}
	last2 := 1000.0
	r = &cibaRec{Interval: 5, LastPollAt: &last2}
	if out := cibaTokenStep(r, last2+4999, func(*cibaRec, float64) string { return "pending" }); out.Error != "slow_down" || out.Interval != 10 {
		t.Fatalf("a poll too soon slows down: %+v", out)
	}
}

func TestN1zCibaFileStore(t *testing.T) {
	if v, err := NewFileApprovalStore(t.TempDir()).Get("k"); err == nil || v != nil {
		t.Fatalf("a path that cannot be read is an error, not an empty store: %v %v", v, err)
	}
	s := NewFileApprovalStore(filepath.Join(t.TempDir(), "s.json"))
	if ok, err := s.Cas("k", 0, "v"); !ok || err != nil {
		t.Fatalf("cas: %v %v", ok, err)
	}
	if v, err := s.Get("k"); err != nil || v == nil || v.Version != 1 || v.Value != "v" {
		t.Fatalf("a written value is read back at version 1: %+v %v", v, err)
	}
	if ok, _ := s.Cas("k", 0, "w"); ok {
		t.Fatal("a stale version must lose")
	}
}

func TestN1zCibaDurableBroker(t *testing.T) {
	if b, err := NewDurableCibaBroker(nil, nil, nil, nil); err == nil || b != nil {
		t.Fatalf("a store is required: %v", err)
	}
	boom := errors.New("boom")
	es := &l7xStore{inner: NewMemoryApprovalStore(), getErr: boom}
	b := l7xBroker(t, es)
	if _, err := b.Token("x"); err != boom {
		t.Errorf("token: %v", err)
	}
	if _, err := b.Resolve("x", "approve", "u"); err != boom {
		t.Errorf("resolve: %v", err)
	}

	st := &l7xStore{inner: NewMemoryApprovalStore()}
	b = l7xBroker(t, st)
	st.inner.Cas("a:rid", 0, "garbage")
	if _, err := b.Poll("rid"); err == nil || strings.Contains(err.Error(), "unknown auth_req_id") {
		t.Errorf("a malformed record is its own error: %v", err)
	}
	if _, err := b.Token("rid"); err == nil {
		t.Error("token on a malformed record must fail")
	}
	st.inner.Cas("s:s1", 0, "rid")
	if _, err := b.Start(l7xStepUp(), CibaRequestOptions{}); err == nil {
		t.Error("an index pointing at a malformed record must fail the start")
	}

	m := l7xRecMap("done")
	m["consumed"] = true
	st.inner.Cas("a:done", 0, m)
	st.cas = 0
	out, err := b.Token("done")
	if err != nil || out.Error != "invalid_grant" || out.Interval != 5 || st.cas != 0 {
		t.Fatalf("a consumed record is refused without a write: %+v %v cas=%d", out, err, st.cas)
	}

	fl := &n1zFlakyStore{inner: NewMemoryApprovalStore(), failCas: 1}
	fb := l7xBroker(t, fl)
	req, err := fb.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := fb.Poll(req.AuthReqID); err != nil || s != "pending" {
		t.Fatalf("a lost record write is retried, so the returned id has a record: %q %v", s, err)
	}
}

func TestN1zCibaDurableNotifier(t *testing.T) {
	var seen []CibaSession
	b, err := NewDurableCibaBroker(NewMemoryApprovalStore(), func() float64 { return 1000 }, nil, func(s CibaSession) { seen = append(seen, s); panic("notifier") })
	if err != nil {
		t.Fatal(err)
	}
	req, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := b.Resolve(req.AuthReqID, "approve", "u")
	if err != nil || len(seen) != 1 || seen[0].AuthReqID != req.AuthReqID || snap.Status != "approved" {
		t.Fatalf("the notifier runs once and its panic changes nothing: %v %d %+v", err, len(seen), snap)
	}
}
