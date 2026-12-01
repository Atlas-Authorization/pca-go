package pca

import (
	"math/big"
	"strings"
	"testing"
)

func TestP3xMpcStringifyEscapesEachControlCharacter(t *testing.T) {
	cases := map[string]string{
		"\\": `"\\"`, "\"": `"\""`, "\b": `"\b"`, "\f": `"\f"`, "\n": `"\n"`, "\r": `"\r"`, "\t": `"\t"`,
		"\x01": `"\u0001"`, "\x1f": `"\u001f"`, "\x7f": "\"\x7f\"", "é": `"é"`,
	}
	for in, want := range cases {
		if got, err := MpcStringify(in); err != nil || got != want {
			t.Errorf("%q: got %q %v want %q", in, got, err, want)
		}
	}
}

func TestP3xMpcStringifyBigIntegersAndErrors(t *testing.T) {
	if got, err := MpcStringify([]any{big.NewInt(12345), new(big.Int).Lsh(big.NewInt(1), 70)}); err != nil || got != "[12345,1180591620717411303424]" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, err := MpcStringify(make(chan int)); err == nil || got != "" || !strings.HasPrefix(err.Error(), "stringify: unsupported value") {
		t.Fatalf("got %q %v", got, err)
	}
	if f, err := MpcEncodeFrame(make(chan int), "msg", "s", 0, "r", 0); err == nil || f != nil {
		t.Fatalf("a bad version value: %v %v", f, err)
	}
	if f, err := MpcEncodeFrame(1, "msg", "s", 0, "r", make(chan int)); err == nil || f != nil {
		t.Fatalf("a bad body value: %v %v", f, err)
	}
	if f, err := MpcEncodeFrame(1, "msg", "s", make(chan int), "r", 0); err == nil || f != nil {
		t.Fatalf("a bad sequence value: %v %v", f, err)
	}
}

func TestP3xMpcKeyOrderIsOnlyRecordedWhileEveryKeyIsStillPresent(t *testing.T) {
	o := mpcParseObject([]byte(`{"a":1,"c":2}`))
	if o == nil {
		t.Fatal("parse failed")
	}
	if got, err := MpcStringify(o); err != nil || got != `{"a":1,"c":2}` {
		t.Fatalf("control: %q %v", got, err)
	}
	delete(o, "a")
	o["b"] = 3
	if keys, ok := mpcKeyOrder(o); ok || keys != nil {
		t.Fatalf("a replaced key kept its recorded order: %v %v", keys, ok)
	}
	if got, err := MpcStringify(o); err != nil || got != `{"b":3,"c":2}` {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestP3xMpcEnvelopeNeedsTheVersionMember(t *testing.T) {
	full := map[string]any{"v": 1, "ty": "msg", "sid": "s", "seq": 0, "rd": "r", "d": nil}
	if !mpcEnvelopeOK(full) {
		t.Fatal("control envelope refused")
	}
	noV := map[string]any{"x": 1, "ty": "msg", "sid": "s", "seq": 0, "rd": "r", "d": nil}
	if mpcEnvelopeOK(noV) {
		t.Fatal("an envelope without v was accepted")
	}
}

func TestP3xMpcVersionMismatchAndBlameRefusalsReturnZero(t *testing.T) {
	if v, ok := MpcVersionMismatch([]byte("not json")); v != 0 || ok {
		t.Fatalf("got %d %v", v, ok)
	}
	if p, ok := MpcBlameFrom(0, &MpcAuditResult{}); p != 0 || ok {
		t.Fatalf("got %d %v", p, ok)
	}
}

func TestP3xMpcAwParseRefusesAShortMacList(t *testing.T) {
	if _, err := MpcAwParse([]*big.Int{big.NewInt(1)}, 0, 0, 1, 1, false); err == nil || err.Error() != "paParse: short input" {
		t.Fatalf("got %v", err)
	}
}

func TestP3xMpcUnb64RefusesAnUndecodableString(t *testing.T) {
	if _, err := MpcUnb64("AAA", -1); err == nil || err.Error() != "bad base64" {
		t.Fatalf("got %v", err)
	}
}

func TestP3xMpcSideParseRefusesAPeerAtTheBound(t *testing.T) {
	_, err := mpcSideParse([]any{[]any{1e9, []any{}}}, 0, []int{1000000000})
	if err == nil || err.Error() != "bad peer entry" {
		t.Fatalf("got %v", err)
	}
	if out, err := mpcSideParse([]any{[]any{1.0, []any{}}}, 0, []int{1}); err != nil || len(out) != 1 || out[0].Peer != 1 {
		t.Fatalf("control: %v %v", out, err)
	}
}

func p3xDisc(bits []int, y, z *big.Int, peer int, recv, rho []*big.Int) MpcSlotDisclosure {
	d := MpcSlotDisclosure{Bits: bits, Y: y, Z: z}
	if recv != nil {
		d.Recv = []MpcPeerEntry{{Peer: peer, Vals: recv}}
	}
	if rho != nil {
		d.Rho = []MpcPeerEntry{{Peer: peer, Vals: rho}}
	}
	return d
}

func TestP3xMpcAuditAcceptsANonCanonicalMaskAndShortBitLists(t *testing.T) {
	x := big.NewInt(7)
	nonCanonical := new(big.Int).Add(new(big.Int).SetUint64(mpcPrimeU64), x)
	zero := func() *big.Int { return new(big.Int) }
	all := map[int][]MpcSlotDisclosure{
		0: {p3xDisc(nil, zero(), zero(), 1, []*big.Int{x}, []*big.Int{x})},
		1: {p3xDisc(nil, zero(), zero(), 0, []*big.Int{x}, []*big.Int{nonCanonical})},
	}
	res, err := MpcAuditDisclosures(all, []*big.Int{big.NewInt(5)})
	if err != nil || len(res.SelfBad) != 0 || len(res.PairBad) != 0 {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestP3xMpcAuditRefusesADisclosureThatMissesAPeer(t *testing.T) {
	x := big.NewInt(7)
	zero := func() *big.Int { return new(big.Int) }
	// my own slot lacks the peer's tables
	noTables := map[int][]MpcSlotDisclosure{0: {p3xDisc(nil, zero(), zero(), 1, nil, nil)}, 1: {p3xDisc(nil, zero(), zero(), 0, []*big.Int{x}, []*big.Int{x})}}
	if _, err := MpcAuditDisclosures(noTables, []*big.Int{big.NewInt(5)}); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("own tables: %v", err)
	}
	// the peer's rho table is missing (empty gadget, so no length check can catch it)
	peerNoRho := map[int][]MpcSlotDisclosure{
		0: {p3xDisc(nil, zero(), zero(), 1, []*big.Int{}, []*big.Int{})},
		1: {p3xDisc(nil, zero(), zero(), 0, []*big.Int{}, nil)},
	}
	if _, err := MpcAuditDisclosures(peerNoRho, []*big.Int{}); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("peer rho: %v", err)
	}
	// the peer's rho table is present but shorter than the gadget
	short := map[int][]MpcSlotDisclosure{
		0: {p3xDisc(nil, zero(), zero(), 1, []*big.Int{x}, []*big.Int{x})},
		1: {p3xDisc(nil, zero(), zero(), 0, []*big.Int{x}, []*big.Int{})},
	}
	if _, err := MpcAuditDisclosures(short, []*big.Int{big.NewInt(5)}); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("short rho: %v", err)
	}
}
