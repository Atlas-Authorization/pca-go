package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestN5yDkgBindKeepsForeignErrors(t *testing.T) {
	plain := errors.New("plain")
	if got := dkgBind(2, plain); got != plain {
		t.Fatalf("%v", got)
	}
	ce := killDkgIs(t, dkgBind(2, dkgErr("malformed", "m")), "malformed", "m")
	if !ce.HasPeer || ce.Peer != 2 {
		t.Fatalf("%+v", ce)
	}
}

// A message of exactly the cap is accepted, one byte more is oversize.
func TestN5yDkgEncodeCapBoundary(t *testing.T) {
	sid := []byte("s")
	b0, err := EncodeDkgMessage(sid, "echo", DkgObject{{"p", ""}})
	if err != nil {
		t.Fatal(err)
	}
	pad := DkgMaxMessageBytes - len(b0)
	b, err := EncodeDkgMessage(sid, "echo", DkgObject{{"p", strings.Repeat("a", pad)}})
	if err != nil || len(b) != DkgMaxMessageBytes {
		t.Fatalf("%d %v", len(b), err)
	}
	_, err = EncodeDkgMessage(sid, "echo", DkgObject{{"p", strings.Repeat("a", pad+1)}})
	killDkgIs(t, err, "oversize", "")
}

// Every refusal of a wire message returns an empty kind and body beside the error.
func TestN5yDkgDecodeRefusalsReturnNothing(t *testing.T) {
	sid := []byte("s")
	sidText := B64u(sid)
	cases := map[string][]byte{
		"oversize":      []byte(strings.Repeat(" ", DkgMaxMessageBytes+1)),
		"not json":      []byte("{"),
		"not a record":  []byte("[]"),
		"wrong version": []byte(`{"v":2,"sid":"` + sidText + `","kind":"echo","body":{}}`),
		"unknown kind":  []byte(`{"v":1,"sid":"` + sidText + `","kind":"zzz","body":{}}`),
		"kind not text": []byte(`{"v":1,"sid":"` + sidText + `","kind":5,"body":{}}`),
		"other session": []byte(`{"v":1,"sid":"AAAA","kind":"echo","body":{}}`),
	}
	for name, b := range cases {
		k, body, err := DecodeDkgMessage(b, sid)
		if err == nil || k != "" || body != nil {
			t.Errorf("%s: %q %v %v", name, k, body, err)
		}
	}
	if k, _, err := DecodeDkgMessage([]byte(`{"v":1,"sid":"`+sidText+`","kind":"echo","body":{}}`), sid); err != nil || k != "echo" {
		t.Errorf("valid: %q %v", k, err)
	}
}

func TestN5yDkgB64FieldRefusalReturnsEmpty(t *testing.T) {
	for _, x := range []any{"!!", 5, "AAAA"} {
		if s, err := dkgB64Field(x, "field", 32); err == nil || s != "" {
			t.Errorf("%v: %q %v", x, s, err)
		}
	}
}

func TestN5yDkgDriverRefusesDuplicateParticipant(t *testing.T) {
	for _, ids := range [][]int64{{1, 1, 2}, {1, 2, 2}} {
		_, err := RunDkgOverChannel(&killDkgChan{}, RunDkgOpts{T: 1, Participants: ids, SessionID: []byte("s")})
		killDkgIs(t, err, "protocol", "participants must be distinct positive integers within the cap")
	}
}

func TestN5yDkgDriverRefusesBadCoefficients(t *testing.T) {
	ch := &killDkgChan{}
	_, err := RunDkgOverChannel(ch, RunDkgOpts{T: 2, Participants: []int64{1, 2}, SessionID: []byte("s"), Coefficients: [][]byte{make([]byte, 32)}})
	if err == nil || err.Error() != "dkgRound1: coefficients.length must equal t (2)" {
		t.Fatalf("%v", err)
	}
}

// n5yDkgChan is the scripted peer with one failing broadcast, and honest empty rebuttals.
type n5yDkgChan struct {
	*killDkgChan
	failKind  string
	err       error
	complaint any
}

func (c *n5yDkgChan) Broadcast(kind string, body any) error {
	if kind == c.failKind {
		return c.err
	}
	return c.killDkgChan.Broadcast(kind, body)
}

func (c *n5yDkgChan) Collect(kind string, from []int64, timeoutMs float64) ([]DkgCollected, error) {
	switch {
	case kind == "rebuttals":
		return []DkgCollected{{From: 2, Body: killDkgWire(c.sid, kind, DkgObject{{"rebuttals", []any{}}})}}, nil
	case kind == "complaints" && c.complaint != nil:
		return []DkgCollected{{From: 2, Body: killDkgWire(c.sid, kind, DkgObject{{"complaints", c.complaint}})}}, nil
	}
	return c.killDkgChan.Collect(kind, from, timeoutMs)
}

func n5yDkgRun(t *testing.T, ch *n5yDkgChan) error {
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

func TestN5yDkgDriverBroadcastFailuresAbort(t *testing.T) {
	for _, kind := range []string{"round1", "complaints", "rebuttals", "echo"} {
		boom := dkgErr("closed", "broadcast of "+kind+" failed")
		if err := n5yDkgRun(t, &n5yDkgChan{killDkgChan: &killDkgChan{}, failKind: kind, err: boom}); err != boom {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestN5yDkgDriverBindsBadComplaintsToPeer(t *testing.T) {
	err := n5yDkgRun(t, &n5yDkgChan{killDkgChan: &killDkgChan{}, complaint: "x"})
	ce := killDkgIs(t, err, "malformed", "complaints is not a bounded list")
	if !ce.HasPeer || ce.Peer != 2 {
		t.Fatalf("%+v", ce)
	}
}
