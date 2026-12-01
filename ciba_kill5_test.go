package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// p1xKeyStore fails the writes of one key (a lost race or an error) and passes everything else through.
type p1xKeyStore struct {
	inner  ApprovalStore
	key    string
	falseN int
	err    error
}

func (s *p1xKeyStore) Get(k string) (*ApprovalVersioned, error) { return s.inner.Get(k) }

func (s *p1xKeyStore) Cas(k string, exp int, v any) (bool, error) {
	if k == s.key {
		if s.err != nil {
			return false, s.err
		}
		if s.falseN > 0 {
			s.falseN--
			return false, nil
		}
	}
	return s.inner.Cas(k, exp, v)
}

func TestP1xCibaBindingMessageMissingGoalCommitReturnsNothing(t *testing.T) {
	su := l7xStepUp()
	delete(su, "goal")
	for _, name := range []string{"absent", "null"} {
		s := l7xStepUp()
		delete(s, "goal")
		if name == "null" {
			s["goalCommit"] = nil
		}
		got, err := cibaBindingMessage(s, "your agent", math.Inf(1))
		if err == nil || got != "" || !strings.Contains(err.Error(), "goalCommit is missing") {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// an eleven-unit goalCommit keeps only its first ten units
	su["goalCommit"] = "abcdefghijk"
	got, err := cibaBindingMessage(su, "your agent", math.Inf(1))
	if err != nil || !strings.HasSuffix(got, "goal abcdefghij…'") {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP1xCibaCompactRefusesNonASCIIPayee(t *testing.T) {
	su := l7xStepUp()
	su["params"] = map[string]any{"payee": "Zoë"}
	if got, err := cibaCompactBindingMessage(su, 100); err == nil || got != "" || !strings.Contains(err.Error(), "needs an ASCII payee") {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP1xCibaRequestScopeAndIDWithoutVerbOrID(t *testing.T) {
	su := l7xStepUp()
	delete(su, "verb")
	r, err := ToCibaAuthRequest(su, CibaRequestOptions{})
	if err == nil || r.Scope != "openid urn:atlas:pca:stepup:undefined" {
		t.Fatalf("a missing verb is the scope token undefined: %q %v", r.Scope, err)
	}
	su = l7xStepUp()
	delete(su, "id")
	r, err = ToCibaAuthRequest(su, CibaRequestOptions{})
	want, herr := HashCanonical(map[string]any{"d": "atlas-pca/ciba/auth_req_id/v1"})
	if err != nil || herr != nil || r.AuthReqID != want {
		t.Fatalf("a step-up without an id derives its request id from the domain only: %q %q %v", r.AuthReqID, want, err)
	}
	su = l7xStepUp()
	su["id"] = math.NaN()
	if _, err := ToCibaAuthRequest(su, CibaRequestOptions{}); err == nil {
		t.Fatal("an id with no canonical encoding is refused")
	}
}

func TestP1xCibaRequestReservesRoomForTheMatchCode(t *testing.T) {
	def, _ := HashCanonical("def")
	render := map[string]any{"v": 1.0, "kind": "pca-approval-render", "verb": "pay", "def_digest": def, "unreviewed": false, "fields": []any{}}
	rd, err := ApprovalRenderDigest(render)
	if err != nil {
		t.Fatal(err)
	}
	words, err := BindingWords(rd)
	if err != nil {
		t.Fatal(err)
	}
	su := l7xStepUp()
	su["render"], su["renderDigest"] = render, rd
	mc := float64(len("Approve pay on acct") + len(words) + 14)
	r, err := ToCibaAuthRequest(su, CibaRequestOptions{BindingMessage: &CibaBindingMessageOptions{MaxChars: &mc}})
	if err != nil || r.BindingMessage != "Approve pay on acct [match code "+words+"]" {
		t.Fatalf("the reserve is the code length plus 14: %q %v", r.BindingMessage, err)
	}
}

func TestP1xCibaRequiresCibaMalformedReview(t *testing.T) {
	for name, rv := range map[string]map[string]any{
		"no request":   {"kind": "step_up"},
		"null request": {"kind": "step_up", "request": nil},
	} {
		if ok, err := RequiresCiba(rv); ok || err == nil || !strings.Contains(err.Error(), "carries no request") {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	if ok, err := RequiresCiba(map[string]any{"kind": "step_up", "request": map[string]any{"tier": 3.0}}); !ok || err != nil {
		t.Errorf("tier 3: %v %v", ok, err)
	}
	if ok, err := RequiresCiba(map[string]any{"kind": "step_up", "request": map[string]any{"tier": 2.0}}); ok || err != nil {
		t.Errorf("tier 2: %v %v", ok, err)
	}
}

func TestP1xCibaClientNotificationToken(t *testing.T) {
	a, b := NewClientNotificationToken(), NewClientNotificationToken()
	if len(a) != 43 || len(b) != 43 {
		t.Fatalf("256 bits are 43 base64url characters: %d %d", len(a), len(b))
	}
	if a == b || strings.Trim(a, "A") == "" {
		t.Fatalf("a token is random: %q %q", a, b)
	}
}

func TestP1xCibaPingNotStartedReturnsNothing(t *testing.T) {
	if got, err := VerifyPingCallback("Bearer x", map[string]any{"auth_req_id": "a"}, CibaPingFlow{AuthReqID: "a"}); err == nil || got != "" || !strings.Contains(err.Error(), "not started in ping mode") {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP1xCibaMemoryStoreRefusesUnencodableValue(t *testing.T) {
	m := NewMemoryApprovalStore()
	if ok, err := m.Cas("n", 0, math.NaN()); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
	if v, err := m.Get("n"); v != nil || err != nil {
		t.Fatalf("nothing was stored: %v %v", v, err)
	}
}

func TestP1xCibaDurableTTLMustBeFinitePositive(t *testing.T) {
	for _, ttl := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1} {
		v := ttl
		if _, err := NewDurableCibaBroker(NewMemoryApprovalStore(), nil, &v, nil); err == nil {
			t.Errorf("ttl %v must be refused", ttl)
		}
	}
}

func TestP1xCibaDurableStartIndexWrites(t *testing.T) {
	mem := NewMemoryApprovalStore()
	ks := &p1xKeyStore{inner: mem, key: "s:s1", falseN: 1}
	req, err := l7xBroker(t, ks).Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := mem.Get("s:s1"); v == nil || v.Value != req.AuthReqID {
		t.Fatalf("a lost index write is retried until the index names the returned request: %+v", v)
	}
	boom := errors.New("boom")
	if _, err := l7xBroker(t, &p1xKeyStore{inner: NewMemoryApprovalStore(), key: "s:s1", err: boom}).Start(l7xStepUp(), CibaRequestOptions{}); err != boom {
		t.Fatalf("an index write error is returned as itself: %v", err)
	}
	st := &l7xStore{inner: NewMemoryApprovalStore(), casErr: boom}
	if _, err := l7xBroker(t, st).Start(l7xStepUp(), CibaRequestOptions{}); err != boom {
		t.Fatalf("a record write error is returned as itself: %v", err)
	}
}

func TestP1xCibaDurableStartReplacesAConsumedRequest(t *testing.T) {
	b := l7xBroker(t, NewMemoryApprovalStore())
	first, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Resolve(first.AuthReqID, "approve", "u"); err != nil {
		t.Fatal(err)
	}
	if out, err := b.Token(first.AuthReqID); err != nil || !out.OK {
		t.Fatalf("%+v %v", out, err)
	}
	second, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil || second.AuthReqID == first.AuthReqID {
		t.Fatalf("a redeemed request is not handed out again: %v", err)
	}
}

func TestP1xCibaDurableTokenUnknownWritesNothing(t *testing.T) {
	mem := NewMemoryApprovalStore()
	out, err := l7xBroker(t, mem).Token("nope")
	if err != nil || out.Error != "invalid_grant" {
		t.Fatalf("%+v %v", out, err)
	}
	if v, _ := mem.Get("a:nope"); v != nil {
		t.Fatalf("an unknown id must not create a record: %+v", v)
	}
}
