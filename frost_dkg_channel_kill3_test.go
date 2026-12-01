package pca

import (
	"fmt"
	"testing"
	"time"
)

// p2xChan is a scripted three-party channel (self 1, peers 2 and 3) whose peers are honest unless a flag says otherwise.
type p2xChan struct {
	sid         []byte
	st          map[int64]*DkgParticipantState
	pkg         map[int64]DkgRound1Package
	self        DkgRound1Package
	failKind    string
	boom        error
	foreignSid  string
	dupRound1   bool
	emptyShare2 bool
	attack      bool
	froms       map[string][]int64
	tmos        map[string]float64
}

func p2xNewChan(t *testing.T) *p2xChan {
	t.Helper()
	c := &p2xChan{sid: []byte("p2x-dkg-session"), st: map[int64]*DkgParticipantState{}, pkg: map[int64]DkgRound1Package{},
		froms: map[string][]int64{}, tmos: map[string]float64{}}
	for _, id := range []int64{2, 3} {
		r, err := DkgRound1(id, 2, 3, c.sid, DkgRound1Opts{})
		if err != nil {
			t.Fatal(err)
		}
		c.st[id], c.pkg[id] = r.State, r.Package
	}
	return c
}

func (c *p2xChan) Self() int64    { return 1 }
func (c *p2xChan) Peers() []int64 { return []int64{2, 3} }
func (c *p2xChan) Close() error   { return nil }
func (c *p2xChan) Send(to int64, kind string, body any) error {
	return nil
}
func (c *p2xChan) Broadcast(kind string, body any) error {
	if kind == c.failKind {
		return c.boom
	}
	if kind == "round1" {
		p, err := DecodeDkgRound1Package(killDkgWire(c.sid, kind, body), 2)
		if err != nil {
			panic(err)
		}
		c.self = p
	}
	return nil
}

func (c *p2xChan) wire(kind string, body any) any { return killDkgWire(c.sid, kind, body) }

func (c *p2xChan) Collect(kind string, from []int64, timeoutMs float64) ([]DkgCollected, error) {
	c.froms[kind] = append([]int64(nil), from...)
	c.tmos[kind] = timeoutMs
	var out []DkgCollected
	switch kind {
	case "round1":
		for _, id := range from {
			p := c.pkg[id]
			if id == 2 && c.foreignSid != "" {
				p.SessionID = c.foreignSid
			}
			out = append(out, DkgCollected{From: id, Body: c.wire(kind, dkgPackageWire(p))})
			if id == 2 && c.dupRound1 {
				out = append(out, DkgCollected{From: id, Body: c.wire(kind, dkgPackageWire(p))})
			}
		}
	case "share":
		for _, id := range from {
			if id == 2 && c.emptyShare2 {
				out = append(out, DkgCollected{From: id, Body: c.wire(kind, DkgObject{})})
				continue
			}
			shares, err := DkgRound2(c.st[id], []DkgRound1Package{c.self, c.pkg[2], c.pkg[3]})
			if err != nil {
				panic(err)
			}
			for _, s := range shares {
				if s.To == 1 {
					body := DkgObject{{"from", s.From}, {"to", s.To}, {"sessionId", s.SessionID}, {"share", B64u(s.Share)}, {"sig", s.Sig}}
					out = append(out, DkgCollected{From: id, Body: c.wire(kind, body)})
				}
			}
		}
	case "complaints":
		for _, id := range from {
			list := []any{}
			if c.attack && id == 3 {
				list = append(list, DkgObject{{"accused", int64(2)}, {"accuser", int64(3)}, {"sessionId", B64u(c.sid)},
					{"revealedShare", killDkgB32}, {"shareSig", killDkgB64}})
			}
			out = append(out, DkgCollected{From: id, Body: c.wire(kind, DkgObject{{"complaints", list}})})
		}
	case "rebuttals":
		for _, id := range from {
			list := []any{}
			if c.attack && id == 2 {
				list = append(list, DkgObject{{"accused", int64(2)}, {"accuser", int64(3)}, {"sessionId", B64u(c.sid)},
					{"presentedShare", killDkgB32}, {"shareSig", killDkgB64}})
			}
			out = append(out, DkgCollected{From: id, Body: c.wire(kind, DkgObject{{"rebuttals", list}})})
		}
	default:
		return nil, dkgErr("timeout", "scripted stop")
	}
	return out, nil
}

func p2xRun(c *p2xChan, tmo *float64) (*RunDkgResult, error) { return p2xRunOn(c, c.sid, tmo) }

func p2xRunOn(ch DkgChannel, sid []byte, tmo *float64) (*RunDkgResult, error) {
	return RunDkgOverChannel(ch, RunDkgOpts{T: 2, Participants: []int64{1, 2, 3}, SessionID: sid, TimeoutMs: tmo})
}

func TestP2xDriverTimeoutDefaultAndExplicit(t *testing.T) {
	c := p2xNewChan(t)
	_, err := p2xRun(c, nil)
	killDkgIs(t, err, "timeout", "scripted stop")
	for _, k := range []string{"round1", "share", "complaints", "rebuttals", "echo"} {
		if c.tmos[k] != 30000 {
			t.Fatalf("%s default timeout %v", k, c.tmos[k])
		}
	}
	tmo := 1234.0
	c = p2xNewChan(t)
	_, err = p2xRun(c, &tmo)
	killDkgIs(t, err, "timeout", "scripted stop")
	if c.tmos["round1"] != 1234 || c.tmos["echo"] != 1234 {
		t.Fatalf("explicit timeout %v %v", c.tmos["round1"], c.tmos["echo"])
	}
}

func TestP2xDriverBroadcastFailuresAbort(t *testing.T) {
	for _, kind := range []string{"complaints", "rebuttals", "echo"} {
		c := p2xNewChan(t)
		c.failKind, c.boom = kind, dkgErr("closed", "broadcast "+kind)
		if _, err := p2xRun(c, nil); err != c.boom {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

func TestP2xDriverRefusesAPackageOfAnotherSession(t *testing.T) {
	c := p2xNewChan(t)
	c.foreignSid = B64u([]byte("another session"))
	_, err := p2xRun(c, nil)
	ce := killDkgIs(t, err, "wrong-session", "package names another session")
	if ce.Peer != 2 {
		t.Fatalf("peer %d", ce.Peer)
	}
}

func TestP2xDriverRoundTwoErrorIsReturned(t *testing.T) {
	c := p2xNewChan(t)
	c.dupRound1 = true
	_, err := p2xRun(c, nil)
	if err == nil || err.Error() != "dkgRound2: duplicate identifiers in round-1 packages" {
		t.Fatalf("got %v", err)
	}
}

func TestP2xDriverMalformedShareNamesItsSender(t *testing.T) {
	c := p2xNewChan(t)
	c.emptyShare2 = true
	_, err := p2xRun(c, nil)
	ce := killDkgIs(t, err, "malformed", "")
	if ce.Peer != 2 || !ce.HasPeer {
		t.Fatalf("%+v", ce)
	}
}

func TestP2xDriverBadRebuttalConvictsTheAccused(t *testing.T) {
	c := p2xNewChan(t)
	c.attack = true
	_, err := p2xRun(c, nil)
	killDkgIs(t, err, "timeout", "scripted stop")
	// peer 2 answered a non-receipt complaint with a share that does not verify, so peer 2 is out and peer 3 stays in.
	if got := fmt.Sprint(c.froms["echo"]); got != "[3]" {
		t.Fatalf("echo collected from %s", got)
	}
}

func TestP2xDriverMalformedRebuttalBodyNamesItsSender(t *testing.T) {
	c := p2xNewChan(t)
	c2 := &p2xBadRebuttals{c}
	_, err := p2xRunOn(c2, c.sid, nil)
	ce := killDkgIs(t, err, "malformed", "")
	if ce.Peer != 2 || !ce.HasPeer {
		t.Fatalf("%+v", ce)
	}
}

type p2xBadRebuttals struct{ *p2xChan }

func (c *p2xBadRebuttals) Collect(kind string, from []int64, timeoutMs float64) ([]DkgCollected, error) {
	out, err := c.p2xChan.Collect(kind, from, timeoutMs)
	if kind == "rebuttals" && err == nil {
		out[0].Body = c.wire(kind, DkgObject{})
	}
	return out, err
}

func TestP2xDkgPosIntLargestSafeInteger(t *testing.T) {
	if v, err := dkgPosInt(float64(frostMaxSafeInt), "n"); err != nil || v != int64(frostMaxSafeInt) {
		t.Fatalf("2^53-1 is accepted: %v %v", v, err)
	}
	_, err := dkgPosInt(float64(frostMaxSafeInt)+1, "n")
	killDkgIs(t, err, "malformed", "n is not a positive integer")
}

func TestP2xDkgListRefusesANonRecord(t *testing.T) {
	_, err := DecodeDkgComplaints("x")
	killDkgIs(t, err, "malformed", "complaints is not an object")
	_, err = DecodeDkgRebuttals(map[string]any{"rebuttals": []any{}, "extra": 1.0})
	killDkgIs(t, err, "malformed", "rebuttals has unexpected or missing members")
}

func TestP2xInboxIgnoresAnUnknownSender(t *testing.T) {
	sid := []byte("s")
	in := NewDkgInbox(sid, []int64{2})
	msg, err := EncodeDkgMessage(sid, "echo", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	in.Accept(99, []byte("not json"))
	in.Accept(99, msg)
	_, err = in.Collect("echo", []int64{99}, 30)
	killDkgIs(t, err, "timeout", "")
}

func TestP2xInboxCollectIsWokenAndLeavesNoWaiter(t *testing.T) {
	sid := []byte("s")
	in := NewDkgInbox(sid, []int64{2})
	msg, err := EncodeDkgMessage(sid, "echo", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() {
		_, err := in.Collect("echo", []int64{2}, 20000)
		res <- err
	}()
	registered := false
	for i := 0; i < 5000 && !registered; i++ {
		in.mu.Lock()
		registered = len(in.waiters) == 1
		in.mu.Unlock()
		if !registered {
			time.Sleep(time.Millisecond)
		}
	}
	if !registered {
		t.Fatal("a waiting Collect registers a waiter")
	}
	in.Accept(2, msg)
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an accepted message must wake the waiting Collect")
	}
	in.mu.Lock()
	left := len(in.waiters)
	in.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d waiters left behind", left)
	}
}
