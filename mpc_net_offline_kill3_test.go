package pca

// Shared harness for the survivor tests of the OT roles and the offline phase. n3wMesh is a hand-built mesh whose inbox a test fills
// directly (no sockets); n3wFailOnSend makes one named outgoing round fail; n3wHub runs two honest offline parties in memory so the
// message of one of them can be rewritten on the way.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"sync"
	"testing"
	"time"
)

func n3wMesh(self int, peers ...int) *MpcMesh {
	m := l12bMesh(self, peers...)
	m.recvTO = time.Second
	return m
}

// n3wFeed queues a message from peer for round, as if the peer had sent it.
func n3wFeed(m *MpcMesh, peer int, round string, d any) {
	m.mu.Lock()
	l := m.links[peer]
	l.inbox = append(l.inbox, mpcInboxItem{f: map[string]any{"rd": round, "d": d}, size: 1})
	l.inboxByte++
	m.wakeLocked()
	m.mu.Unlock()
}

// n3wCloseLink marks the link closed, so a receive on an empty inbox reports a disconnect.
func n3wCloseLink(m *MpcMesh, peer int) {
	m.mu.Lock()
	m.links[peer].closed = true
	m.wakeLocked()
	m.mu.Unlock()
}

// n3wFailOnSend poisons the mesh while the first frame containing marker is being sent, so that Send returns the failure.
func n3wFailOnSend(m *MpcMesh, marker string) {
	m.cfg.Tamper = func(to int, raw []byte) [][]byte {
		if bytes.Contains(raw, []byte(marker)) {
			m.Fail(mpcAbortF("local", nil, m.selfID, "scripted send failure", ""))
		}
		return [][]byte{raw}
	}
}

type n3wHub struct {
	mu   sync.Mutex
	cv   *sync.Cond
	box  map[string]any
	dead bool
}

func newN3wHub() *n3wHub {
	h := &n3wHub{box: map[string]any{}}
	h.cv = sync.NewCond(&h.mu)
	return h
}

func (h *n3wHub) kill() {
	h.mu.Lock()
	h.dead = true
	h.mu.Unlock()
	h.cv.Broadcast()
}

// party builds the arguments of one of two offline parties. tamper, when set, rewrites what this party sends in each round.
func (h *n3wHub) party(id int, mesh *MpcMesh, tamper func(rd string, d any) any) mpcOfflineArgs {
	peer := 1 - id
	bad := func(p int, what string) error { return mpcAbortF("malformed", mpcIntP(p), id, what, "") }
	arr := func(p int, raw any, ln int) ([]*big.Int, error) {
		if a := MpcUnhxArray(raw, ln); a != nil {
			return a, nil
		}
		return nil, bad(p, fmt.Sprintf("expected %d canonical field elements", ln))
	}
	fail := func(e *MpcNetAbort) error {
		mesh.Fail(e)
		h.kill()
		return e
	}
	ex := func(rd string, mine func(int) any, parse mpcParse, _ time.Duration) (map[int]any, error) {
		d := mine(peer)
		if tamper != nil {
			d = tamper(rd, d)
		}
		wire, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		var sent any
		if err := json.Unmarshal(wire, &sent); err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.box[rd+"|"+strconv.Itoa(id)] = sent
		h.mu.Unlock()
		h.cv.Broadcast()
		key := rd + "|" + strconv.Itoa(peer)
		var raw any
		h.mu.Lock()
		for {
			if v, ok := h.box[key]; ok {
				raw = v
				break
			}
			if h.dead {
				h.mu.Unlock()
				return nil, errors.New("hub closed")
			}
			h.cv.Wait()
		}
		h.mu.Unlock()
		pv, err := parse(peer, raw)
		if err != nil {
			var ne *MpcNetAbort
			if !errors.As(err, &ne) {
				ne = mpcAbortF("malformed", mpcIntP(peer), id, fmt.Sprintf("round '%s': %v", rd, err), "")
			}
			return nil, fail(ne)
		}
		return map[int]any{peer: pv}, nil
	}
	return mpcOfflineArgs{mesh: mesh, id: id, n: 2, C: MpcChainCount(2), keys: MpcMacKeys, partners: MpcSacrificeParts, sessionID: "sess-1",
		input: MpcDecisionVector{Allow: 1, T: 2, RQuant: 1}, Q: 2, exchange: ex, bad: bad, arr: arr, fail: fail}
}

// n3wRunOffline runs party 0 against an honest party 1 whose outgoing messages tamper may rewrite, and returns party 0's verdict.
func n3wRunOffline(t *testing.T, tamper func(rd string, d any) any) (*MpcNetPrep, error) {
	t.Helper()
	g := mpcmSetup(t, 2)
	m0, m1 := g.mesh(t, 0, nil, nil), g.mesh(t, 1, nil, nil)
	h := newN3wHub()
	a1 := h.party(1, m1, tamper)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = mpcRunOfflineNet(a1)
	}()
	prep, err := mpcRunOfflineNet(h.party(0, m0, nil))
	h.kill()
	<-done
	return prep, err
}

func n3wReplaceRound(round string, v any) func(rd string, d any) any {
	return func(rd string, d any) any {
		if rd == round {
			return v
		}
		return d
	}
}

func TestN3wOfflineHonestRunCompletes(t *testing.T) {
	prep, err := n3wRunOffline(t, nil)
	if err != nil || prep == nil || prep.Mode != "no-dealer" {
		t.Fatalf("an honest two-party run must complete: %+v %v", prep, err)
	}
}

func TestN3wOfflineRefusesAnUnparsableBaseOtPoint(t *testing.T) {
	r := make([]any, MpcOtKappa)
	for i := range r {
		r[i] = "zz"
	}
	_, err := n3wRunOffline(t, n3wReplaceRound("ob-R", r))
	a := mpcmWantAbort(t, err, "malformed", 1)
	if got := a.Error(); !bytes.Contains([]byte(got), []byte("bad point")) {
		t.Fatalf("detail: %s", got)
	}
}

func TestN3wOfflineRefusesABadInputShare(t *testing.T) {
	_, err := n3wRunOffline(t, n3wReplaceRound("in-share", []any{"zz"}))
	a := mpcmWantAbort(t, err, "malformed", 1)
	if got := a.Error(); !bytes.Contains([]byte(got), []byte("canonical field elements")) {
		t.Fatalf("detail: %s", got)
	}
}

func TestN3wOfflineRefusesABadTagLayerMessage(t *testing.T) {
	_, err := n3wRunOffline(t, n3wReplaceRound("ox3.0.u", "nope"))
	a := mpcmWantAbort(t, err, "malformed", 1)
	if got := a.Error(); !bytes.Contains([]byte(got), []byte("bad extension message")) {
		t.Fatalf("detail: %s", got)
	}
}
