package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func killDkgIs(t *testing.T, err error, code, detail string) *DkgChannelError {
	t.Helper()
	var ce *DkgChannelError
	if !errors.As(err, &ce) || ce.Code != code || (detail != "" && ce.Detail != detail) {
		t.Fatalf("want %s %q, got %v", code, detail, err)
	}
	return ce
}

func killDkgW(v any) string {
	var sb strings.Builder
	if err := dkgWriteJSON(&sb, v); err != nil {
		return "ERR:" + err.Error()
	}
	return sb.String()
}

func TestKillDkgErrorTextUsesDecimalPeer(t *testing.T) {
	if got := dkgErrPeer("timeout", 25, "x").Error(); got != "dkg channel (timeout, peer 25): x" {
		t.Fatal(got)
	}
	if got := dkgErr("timeout", "x").Error(); got != "dkg channel (timeout): x" {
		t.Fatal(got)
	}
}

func TestKillDkgWriteJSON(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{nil, "null"}, {true, "true"}, {"a", `"a"`}, {int(7), "7"}, {int64(-12), "-12"}, {1.5, "1.5"}, {math.NaN(), "null"},
		{math.Inf(1), "null"}, {math.Inf(-1), "null"}, {0.0, "0"}, {[]any{1.0, "b"}, `[1,"b"]`}, {[]string{"a", "b"}, `["a","b"]`},
		{map[string]any{"b": 1.0, "a": 2.0}, `{"a":2,"b":1}`}, {DkgObject{{"z", 1.0}, {"a", nil}}, `{"z":1,"a":null}`},
	} {
		if got := killDkgW(c.v); got != c.want {
			t.Fatalf("%v: got %s want %s", c.v, got, c.want)
		}
	}
	bad := "\xed\xa0\x80"
	for name, v := range map[string]any{
		"stringer that is no number": time.Second,
		"unsupported element":        []any{make(chan int)},
		"lone surrogate key":         DkgObject{{bad, 1.0}},
		"unsupported member value":   DkgObject{{"k", make(chan int)}},
		"unsupported type":           struct{}{},
		"lone surrogate string":      bad,
	} {
		if got := killDkgW(v); !strings.HasPrefix(got, "ERR:") {
			t.Fatalf("%s must be refused, got %s", name, got)
		}
	}
}

func TestKillDkgEnvelopeErrors(t *testing.T) {
	sid := []byte("session-1")
	if _, err := dkgEncodeEnvelope(sid, make(chan int), nil); err == nil {
		t.Fatal("an unsupported kind must be refused")
	}
	if _, err := dkgEncodeEnvelope(sid, "round1", make(chan int)); err == nil {
		t.Fatal("an unsupported body must be refused")
	}
	b, err := EncodeDkgMessage(sid, "echo", map[string]any{})
	if err != nil || string(b) != `{"v":1,"sid":"`+B64u(sid)+`","kind":"echo","body":{}}` {
		t.Fatalf("%s %v", b, err)
	}
}

func TestKillDkgDecodeMessageErrors(t *testing.T) {
	sid := []byte("session-1")
	valid, _ := EncodeDkgMessage(sid, "echo", map[string]any{})
	kind, body, err := DecodeDkgMessage(valid, sid)
	if err != nil || kind != "echo" || body == nil {
		t.Fatalf("valid: %q %v %v", kind, body, err)
	}
	for _, c := range []struct{ in, detail string }{
		{"not json", "message is not strict JSON"},
		{`{"v":1}`, "envelope has unexpected or missing members"},
		{`[]`, "envelope is not an object"},
		{`{"v":2,"sid":"` + B64u(sid) + `","kind":"echo","body":{}}`, "unsupported wire version"},
		{`{"v":1,"sid":"` + B64u(sid) + `","kind":"zzz","body":{}}`, "unknown message kind"},
		{`{"v":1,"sid":"` + B64u(sid) + `","kind":5,"body":{}}`, "unknown message kind"},
		{`{"v":1,"sid":"AAAA","kind":"echo","body":{}}`, "message names another session"},
	} {
		k, b, err := DecodeDkgMessage([]byte(c.in), sid)
		if k != "" || b != nil {
			t.Fatalf("%s: an error returns no kind or body: %q %v", c.in, k, b)
		}
		killDkgIs(t, err, map[bool]string{true: "wrong-session", false: "malformed"}[c.detail == "message names another session"], c.detail)
	}
	_, _, err = DecodeDkgMessage(make([]byte, DkgMaxMessageBytes+1), sid)
	killDkgIs(t, err, "oversize", "")
}

func TestKillDkgRecordAndFieldErrors(t *testing.T) {
	_, err := dkgRecord("x", []string{"a"}, "thing")
	killDkgIs(t, err, "malformed", "thing is not an object")
	_, err = dkgRecord(map[string]any{"b": 1.0}, []string{"a"}, "thing")
	killDkgIs(t, err, "malformed", "thing has unexpected or missing members")
	if _, err = dkgPosInt(1.0, "n"); err != nil {
		t.Fatalf("1 is a positive integer: %v", err)
	}
	for _, v := range []any{0.0, -1.0, 1.5, "x", nil} {
		_, err = dkgPosInt(v, "n")
		killDkgIs(t, err, "malformed", "n is not a positive integer")
	}
}

var (
	killDkgB32 = strings.Repeat("A", 43)
	killDkgB64 = strings.Repeat("A", 86)
)

func killDkgRound1Body() map[string]any {
	return map[string]any{"identifier": 1.0, "sessionId": "AAAA", "coefficientCommitments": []any{killDkgB32, killDkgB32},
		"proofOfKnowledge": map[string]any{"R": killDkgB32, "mu": killDkgB32}}
}

func TestKillDkgDecodeRound1Package(t *testing.T) {
	p, err := DecodeDkgRound1Package(killDkgRound1Body(), 2)
	if err != nil || p.Identifier != 1 || len(p.CoefficientCommitments) != 2 || p.ProofOfKnowledge.R != killDkgB32 {
		t.Fatalf("valid: %+v %v", p, err)
	}
	mut := func(f func(m map[string]any)) error {
		b := killDkgRound1Body()
		f(b)
		_, err := DecodeDkgRound1Package(b, 2)
		return err
	}
	killDkgIs(t, mut(func(m map[string]any) { m["proofOfKnowledge"] = "x" }), "malformed", "proof of knowledge is not an object")
	killDkgIs(t, mut(func(m map[string]any) { m["coefficientCommitments"] = []any{killDkgB32} }), "malformed", "")
	killDkgIs(t, mut(func(m map[string]any) { m["identifier"] = 0.0 }), "malformed", "identifier is not a positive integer")
	killDkgIs(t, mut(func(m map[string]any) { m["sessionId"] = "A" }), "malformed", "sessionId is not canonical base64url")
	killDkgIs(t, mut(func(m map[string]any) { m["coefficientCommitments"] = []any{killDkgB32, "AAAA"} }), "malformed", "coefficient commitment is not canonical base64url")
	killDkgIs(t, mut(func(m map[string]any) { m["proofOfKnowledge"] = map[string]any{"R": "AAAA", "mu": killDkgB32} }), "malformed", "PoP R is not canonical base64url")
	killDkgIs(t, mut(func(m map[string]any) { m["proofOfKnowledge"] = map[string]any{"R": killDkgB32, "mu": "AAAA"} }), "malformed", "PoP mu is not canonical base64url")
}

func TestKillDkgDecodeShareComplaintRebuttalEcho(t *testing.T) {
	share := func() map[string]any {
		return map[string]any{"from": 1.0, "to": 2.0, "sessionId": "AAAA", "share": killDkgB32, "sig": killDkgB64}
	}
	if s, err := DecodeDkgShareMessage(share()); err != nil || s.From != 1 || s.To != 2 || len(s.Share) != 32 || s.Sig != killDkgB64 {
		t.Fatalf("share: %+v %v", s, err)
	}
	for k, v := range map[string]any{"from": 0.0, "to": 0.0, "sessionId": "A", "share": "AAAA", "sig": "AAAA"} {
		b := share()
		b[k] = v
		_, err := DecodeDkgShareMessage(b)
		killDkgIs(t, err, "malformed", "")
	}
	rec := func(second string) map[string]any {
		return map[string]any{"accused": 1.0, "accuser": 2.0, "sessionId": "AAAA", second: killDkgB32, "shareSig": killDkgB64}
	}
	for _, c := range []struct {
		decode func(x any) error
		second string
		name   string
	}{
		{func(x any) error { _, err := DecodeDkgComplaints(map[string]any{"complaints": []any{x}}); return err }, "revealedShare", "complaint"},
		{func(x any) error { _, err := DecodeDkgRebuttals(map[string]any{"rebuttals": []any{x}}); return err }, "presentedShare", "rebuttal"},
	} {
		if err := c.decode(rec(c.second)); err != nil {
			t.Fatalf("%s valid: %v", c.name, err)
		}
		killDkgIs(t, c.decode("x"), "malformed", c.name+" is not an object")
		for k, v := range map[string]any{"accused": 0.0, "accuser": 0.0, "sessionId": "A", c.second: "AAAA", "shareSig": "AAAA"} {
			b := rec(c.second)
			b[k] = v
			killDkgIs(t, c.decode(b), "malformed", "")
		}
		killDkgIs(t, c.decode(map[string]any{"accused": 1.0}), "malformed", "")
	}
	_, err := DecodeDkgComplaints(map[string]any{"complaints": "x"})
	killDkgIs(t, err, "malformed", "complaints is not a bounded list")
	_, err = DecodeDkgRebuttals(map[string]any{"rebuttals": make([]any, DkgMaxParticipants+1)})
	killDkgIs(t, err, "malformed", "rebuttals is not a bounded list")
	if l, err := DecodeDkgComplaints(map[string]any{"complaints": []any{}}); err != nil || len(l) != 0 {
		t.Fatalf("empty list: %v %v", l, err)
	}
}

func TestKillDkgInboxFailCollectAndUnlock(t *testing.T) {
	in := NewDkgInbox([]byte("s"), []int64{2, 3})
	in.Fail(2, dkgErr("malformed", "first"))
	in.Fail(2, dkgErr("duplicate", "second"))
	_, err := in.Collect("round1", []int64{2}, 50)
	ce := killDkgIs(t, err, "malformed", "first")
	if ce.Peer != 2 || !ce.HasPeer {
		t.Fatalf("the failure names its peer: %+v", ce)
	}
	// a success must release the lock
	in2 := NewDkgInbox([]byte("s"), []int64{2})
	msg, _ := EncodeDkgMessage([]byte("s"), "echo", map[string]any{})
	in2.Accept(2, msg)
	got, err := in2.Collect("echo", []int64{2}, 50)
	if err != nil || len(got) != 1 || got[0].From != 2 {
		t.Fatalf("collect: %v %v", got, err)
	}
	killDkgReturns(t, func() { in2.Accept(2, msg) })
	// a closed inbox fails and must release the lock
	in3 := NewDkgInbox([]byte("s"), []int64{2})
	in3.Close()
	_, err = in3.Collect("echo", []int64{2}, 50)
	killDkgIs(t, err, "closed", "channel closed before all messages arrived")
	killDkgReturns(t, func() { in3.Fail(2, dkgErr("malformed", "x")) })
}

func killDkgReturns(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the inbox lock was not released")
	}
}

func TestKillDkgInboxPeerGoneWakesCollect(t *testing.T) {
	in := NewDkgInbox([]byte("s"), []int64{2})
	res := make(chan error, 1)
	go func() {
		_, err := in.Collect("echo", []int64{2}, 400)
		res <- err
	}()
	time.Sleep(50 * time.Millisecond)
	in.PeerGone(2)
	killDkgIs(t, <-res, "closed", "link ended before its echo message arrived")
}

func TestKillDkgFrameReaderStaysFailed(t *testing.T) {
	var r DkgFrameReader
	hdr := []byte{0xff, 0xff, 0xff, 0xff}
	if _, err := r.Push(hdr); err == nil {
		t.Fatal("an oversize length must be refused")
	}
	_, err := r.Push([]byte{0, 0, 0, 1, 7})
	killDkgIs(t, err, "oversize", "frame length exceeds the cap")
}

type killDkgChan struct {
	sid      []byte
	peerPkg  DkgRound1Package
	peerSt   *DkgParticipantState
	selfPkg  DkgRound1Package
	sendErr  error
	accused  int64
	complain bool
}

func killDkgWire(sid []byte, kind string, body any) any {
	b, err := dkgEncodeEnvelope(sid, kind, body)
	if err != nil {
		panic(err)
	}
	_, out, err := DecodeDkgMessage(b, sid)
	if err != nil {
		panic(err)
	}
	return out
}

func (c *killDkgChan) Self() int64    { return 1 }
func (c *killDkgChan) Peers() []int64 { return []int64{2} }
func (c *killDkgChan) Broadcast(kind string, body any) error {
	if kind == "round1" {
		p, err := DecodeDkgRound1Package(killDkgWire(c.sid, kind, body), 2)
		if err != nil {
			panic(err)
		}
		c.selfPkg = p
	}
	return nil
}
func (c *killDkgChan) Send(to int64, kind string, body any) error { return c.sendErr }
func (c *killDkgChan) Close() error                               { return nil }
func (c *killDkgChan) Collect(kind string, from []int64, timeoutMs float64) ([]DkgCollected, error) {
	switch kind {
	case "round1":
		return []DkgCollected{{From: 2, Body: killDkgWire(c.sid, kind, dkgPackageWire(c.peerPkg))}}, nil
	case "share":
		if c.sendErr != nil {
			return nil, dkgErr("timeout", "scripted stop")
		}
		outs, err := DkgRound2(c.peerSt, []DkgRound1Package{c.selfPkg, c.peerPkg})
		if err != nil {
			panic(err)
		}
		for _, s := range outs {
			if s.To == 1 {
				body := DkgObject{{"from", s.From}, {"to", s.To}, {"sessionId", s.SessionID}, {"share", B64u(s.Share)}, {"sig", s.Sig}}
				return []DkgCollected{{From: 2, Body: killDkgWire(c.sid, kind, body)}}, nil
			}
		}
		panic("no share for the driver")
	case "complaints":
		cl := []any{}
		if c.complain {
			cl = append(cl, DkgObject{{"accused", c.accused}, {"accuser", int64(2)}, {"sessionId", B64u(c.sid)},
				{"revealedShare", killDkgB32}, {"shareSig", killDkgB64}})
		}
		return []DkgCollected{{From: 2, Body: killDkgWire(c.sid, kind, DkgObject{{"complaints", cl}})}}, nil
	}
	return nil, dkgErr("timeout", "scripted stop")
}

func killDkgDriver(t *testing.T, ch *killDkgChan) error {
	t.Helper()
	ch.sid = []byte("kill-dkg-session")
	r, err := DkgRound1(2, 2, 2, ch.sid, DkgRound1Opts{})
	if err != nil {
		t.Fatal(err)
	}
	ch.peerPkg, ch.peerSt = r.Package, r.State
	tmo := 1000.0
	_, err = RunDkgOverChannel(ch, RunDkgOpts{T: 2, Participants: []int64{1, 2}, SessionID: ch.sid, TimeoutMs: &tmo})
	return err
}

func TestKillDkgDriverSendFailureAborts(t *testing.T) {
	boom := dkgErr("closed", "send failed")
	if err := killDkgDriver(t, &killDkgChan{sendErr: boom}); err != boom {
		t.Fatalf("a failed private send must abort the run: %v", err)
	}
}

func TestKillDkgDriverRejectsUnknownAccused(t *testing.T) {
	err := killDkgDriver(t, &killDkgChan{complain: true, accused: 999})
	ce := killDkgIs(t, err, "protocol", "complaint names an invalid accused")
	if ce.Peer != 2 {
		t.Fatalf("peer %d", ce.Peer)
	}
}
