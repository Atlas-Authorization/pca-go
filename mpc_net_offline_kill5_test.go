package pca

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
)

// p3xRunOffline runs two honest in-memory offline parties. mut edits both parties' arguments; tamper rewrites what party 1 sends.
func p3xRunOffline(t *testing.T, mut func(a *mpcOfflineArgs), tamper func(rd string, d any) any) (*MpcNetPrep, *MpcNetPrep, error) {
	t.Helper()
	g := mpcmSetup(t, 2)
	m0, m1 := g.mesh(t, 0, nil, nil), g.mesh(t, 1, nil, nil)
	h := newN3wHub()
	a0, a1 := h.party(0, m0, nil), h.party(1, m1, tamper)
	if mut != nil {
		mut(&a0)
		mut(&a1)
	}
	var p1 *MpcNetPrep
	done := make(chan struct{})
	go func() {
		defer close(done)
		p1, _ = mpcRunOfflineNet(a1)
	}()
	p0, err := mpcRunOfflineNet(a0)
	h.kill()
	<-done
	return p0, p1, err
}

func TestP3xMpcLeBigTruncatesToTheRequestedWidth(t *testing.T) {
	got := mpcLeBig(big.NewInt(0x010203), 2)
	if !bytes.Equal(got, []byte{0x03, 0x02}) {
		t.Fatalf("got %x", got)
	}
	if got := mpcLeBig(big.NewInt(0x0102), 4); !bytes.Equal(got, []byte{0x02, 0x01, 0, 0}) {
		t.Fatalf("padded: %x", got)
	}
}

func TestP3xMpcDecodeURefusesABadTagHex(t *testing.T) {
	raw := map[string]any{"u": MpcB64(make([]byte, MpcOtKappa)), "x": "1", "t": "zz"}
	_, err := mpcDecodeU(raw, 8)
	if err == nil || err.Error() != "bad 128-bit value" {
		t.Fatalf("got %v", err)
	}
	raw["t"] = "1"
	if m, err := mpcDecodeU(raw, 8); err != nil || m.X.Int64() != 1 || m.TComb.Int64() != 1 {
		t.Fatalf("good message: %+v %v", m, err)
	}
}

func TestP3xMpcOfflineRefusesABadGadgetCommitment(t *testing.T) {
	_, _, err := p3xRunOffline(t, nil, n3wReplaceRound("gd-c", "nope"))
	a := mpcmWantAbort(t, err, "malformed", 1)
	if !strings.Contains(a.Error(), "bad gadget commitment") {
		t.Fatalf("detail: %s", a.Error())
	}
}

func TestP3xMpcOfflineRefusesAFailedExtensionCheck(t *testing.T) {
	tamper := func(rd string, d any) any {
		m, ok := d.(map[string]any)
		if rd != "ox1.0.u" || !ok {
			return d
		}
		return map[string]any{"u": m["u"], "x": m["x"], "t": "0"}
	}
	_, _, err := p3xRunOffline(t, nil, tamper)
	var a *MpcNetAbort
	if !errors.As(err, &a) || a.Blamed == nil || *a.Blamed != 1 || !strings.Contains(a.Error(), "OT extension (ox1.0)") {
		t.Fatalf("got %v", err)
	}
}

func TestP3xMpcOfflineRunsSeveralExtensionChunksAndKeepsDisclosures(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	tamper := func(rd string, d any) any {
		mu.Lock()
		seen[rd] = true
		mu.Unlock()
		return d
	}
	p0, p1, err := p3xRunOffline(t, nil, tamper)
	if err != nil || p0 == nil || p1 == nil {
		t.Fatalf("honest run: %v", err)
	}
	for _, rd := range []string{"ox1.0.u", "ox1.1.u", "ox1.0.y", "ox1.1.y"} {
		if !seen[rd] {
			t.Errorf("round %s never ran", rd)
		}
	}
	if want := MpcChainCount(2); len(p0.Triples) != want || len(p1.Triples) != want {
		t.Fatalf("triples: %d and %d, want %d", len(p0.Triples), len(p1.Triples), want)
	}
	// Party 0 received with its own bits; party 1 offered (rho, rho + gad*y1): recv0 = rho1 + bit * gad * y1.
	d0, d1 := p0.Forensics.Disclose(0)[0], p1.Forensics.Disclose(0)[0]
	recv, rho := mpcPeerVals(d0.Recv, 1), mpcPeerVals(d1.Rho, 0)
	gad := p0.Forensics.Gadget
	if len(recv) != len(d0.Bits) || len(rho) != len(d0.Bits) || len(recv) == 0 {
		t.Fatalf("lengths: %d %d %d", len(recv), len(rho), len(d0.Bits))
	}
	for k, b := range d0.Bits {
		want := rho[k]
		if b == 1 {
			want = MpcFAdd(rho[k], MpcFMul(gad[k], d1.Y))
		}
		if recv[k] == nil || recv[k].Cmp(want) != 0 {
			t.Fatalf("row %d: recv %v want %v", k, recv[k], want)
		}
	}
}

func TestP3xMpcOfflineRefusesAnInputChainCountMismatch(t *testing.T) {
	_, _, err := p3xRunOffline(t, func(a *mpcOfflineArgs) { a.C++ }, nil)
	var a *MpcNetAbort
	if !errors.As(err, &a) || a.Kind != "local" || !strings.Contains(a.Error(), "input chain count mismatch") {
		t.Fatalf("got %v", err)
	}
}
