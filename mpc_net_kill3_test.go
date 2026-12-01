package pca

import (
	"math/big"
	"strings"
	"testing"
)

func TestN6yMpcStringifyRefusesUnsupportedValues(t *testing.T) {
	for _, v := range []any{make(chan int), []any{make(chan int)}, map[string]any{"a": make(chan int)}} {
		if s, err := MpcStringify(v); err == nil || s != "" {
			t.Errorf("%T: %q %v", v, s, err)
		}
	}
}

// Only a map built here with exactly the five disclosure members gets the wire order; any other map is sorted, and a parsed one
// keeps the order its peer wrote.
func TestN6yMpcStringifyDisclosureOrderOnlyForTheFullShape(t *testing.T) {
	for _, k := range []string{"bits", "y", "z", "recv", "rho"} {
		got, err := MpcStringify(map[string]any{k: 1})
		if want := `{"` + k + `":1}`; err != nil || got != want {
			t.Errorf("%s alone: %q %v", k, got, err)
		}
	}
	got, err := MpcStringify(map[string]any{"bits": 1, "y": 2, "z": 3, "recv": 4, "rho": nil})
	if want := `{"bits":1,"recv":4,"rho":null,"y":2,"z":3}`; err != nil || got != want {
		t.Errorf("one member null: %q %v", got, err)
	}
	text := `{"rho":[],"recv":[],"z":"2","y":"1","bits":"10"}`
	o := mpcParseObject([]byte(text))
	if o == nil {
		t.Fatal("parse failed")
	}
	if got, err := MpcStringify(o); err != nil || got != text {
		t.Errorf("a parsed record keeps its order: %q %v", got, err)
	}
}

func TestN6yMpcEncodeFrameSizeBoundary(t *testing.T) {
	base, err := MpcEncodeFrame("", "msg", "s", 0, "r", 0)
	if err != nil {
		t.Fatal(err)
	}
	n := MpcMaxFrameBytes - (len(base) - 4)
	if f, err := MpcEncodeFrame(strings.Repeat("a", n), "msg", "s", 0, "r", 0); err != nil || len(f) != MpcMaxFrameBytes+4 {
		t.Fatalf("a body of exactly the maximum is allowed: %d %v", len(f), err)
	}
	if f, err := MpcEncodeFrame(strings.Repeat("a", n+1), "msg", "s", 0, "r", 0); err == nil || f != nil || err.Error() != "frame too large" {
		t.Fatalf("one byte more is refused: %d %v", len(f), err)
	}
}

func TestN6yMpcEncodeFrameRefusesUnsupportedMembers(t *testing.T) {
	bad := make(chan int)
	if f, err := MpcEncodeFrame(bad, "msg", "s", 0, "r", 0); err == nil || f != nil {
		t.Errorf("v: %v %v", f, err)
	}
	if f, err := MpcEncodeFrame("v", "msg", "s", bad, "r", 0); err == nil || f != nil {
		t.Errorf("seq: %v %v", f, err)
	}
	if f, err := MpcEncodeFrame("v", "msg", "s", 0, "r", bad); err == nil || f != nil {
		t.Errorf("d: %v %v", f, err)
	}
}

func TestN6yMpcEnvelopeOKNeedsAVersionMember(t *testing.T) {
	ok := map[string]any{"v": 1.0, "ty": "msg", "sid": "s", "seq": 0.0, "rd": "r", "d": 0.0}
	if !mpcEnvelopeOK(ok) {
		t.Fatal("a well-formed envelope")
	}
	noV := map[string]any{"x": 1.0, "ty": "msg", "sid": "s", "seq": 0.0, "rd": "r", "d": 0.0}
	if mpcEnvelopeOK(noV) {
		t.Fatal("an envelope without a version member")
	}
}

func TestN6yMpcSideParseRefusesAWrongPeerTable(t *testing.T) {
	for _, x := range []any{"x", []any{}, []any{[]any{1.0, []any{}}, []any{2.0, []any{}}}} {
		if _, err := mpcSideParse(x, 1, []int{1}); err == nil || err.Error() != "bad peer table" {
			t.Errorf("%v: %v", x, err)
		}
	}
}

func n6ySlot(peer int, vals ...int64) []MpcPeerEntry {
	row := []*big.Int{}
	for _, v := range vals {
		row = append(row, big.NewInt(v))
	}
	return []MpcPeerEntry{{peer, row}}
}

// Fewer choice bits than gadget entries is read as zero bits, not an out-of-range read.
func TestN6yMpcAuditShortBitsAreZero(t *testing.T) {
	gadget := []*big.Int{big.NewInt(1), big.NewInt(2)}
	mk := func(peer int) MpcSlotDisclosure {
		return MpcSlotDisclosure{Bits: []int{0}, Y: big.NewInt(0), Z: big.NewInt(0), Recv: n6ySlot(peer, 0, 0), Rho: n6ySlot(peer, 0, 0)}
	}
	res, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{0: {mk(1)}, 1: {mk(0)}}, gadget)
	if err != nil || len(res.SelfBad) != 0 || len(res.PairBad) != 0 {
		t.Fatalf("got %+v %v", res, err)
	}
}

// A pair whose transcripts disagree at several gadget positions is reported once.
func TestN6yMpcAuditPairReportedOnce(t *testing.T) {
	gadget := []*big.Int{big.NewInt(1), big.NewInt(2)}
	zero := func(peer int) MpcSlotDisclosure {
		return MpcSlotDisclosure{Bits: []int{0, 0}, Y: big.NewInt(0), Z: big.NewInt(0), Recv: n6ySlot(peer, 0, 0), Rho: n6ySlot(peer, 0, 0)}
	}
	liar := zero(1)
	liar.Recv = n6ySlot(1, 5, 7)
	res, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{0: {liar}, 1: {zero(0)}}, gadget)
	if err != nil || len(res.PairBad) != 1 || res.PairBad[0] != [2]int{0, 1} {
		t.Fatalf("got %+v %v", res, err)
	}
}
