package pca

import (
	"math/big"
	"strings"
	"testing"
)

func TestMpcNetKillDefaultForensicDeadline(t *testing.T) {
	if MpcDefaultForensicDeadlineMs != 30000 {
		t.Fatalf("the reference default forensic window is 30 s: %d", MpcDefaultForensicDeadlineMs)
	}
}

// A built map has no recorded member order, so its members are written sorted (many members so that an unsorted walk of the Go
// map could not reproduce the order by chance).
func TestMpcNetKillStringifySortsBuiltObjects(t *testing.T) {
	m := map[string]any{}
	var want []string
	for c := 'a'; c <= 'z'; c++ {
		m[string(c)] = int(c - 'a')
		want = append(want, `"`+string(c)+`":`+big.NewInt(int64(c-'a')).String())
	}
	got, err := MpcStringify(m)
	if err != nil || got != "{"+strings.Join(want, ",")+"}" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestMpcNetKillStringifyDisclosureRecordKeepsWireOrder(t *testing.T) {
	d := []MpcSlotDisclosure{{Bits: []int{1, 0}, Y: big.NewInt(1), Z: big.NewInt(2)}}
	got, err := MpcStringify(MpcWireDisclosure(d))
	if want := `[{"bits":"10","y":"1","z":"2","recv":[],"rho":[]}]`; err != nil || got != want {
		t.Fatalf("got %q %v", got, err)
	}
	// a sigma opening keeps its own order too
	got, _ = MpcStringify(map[string]any{"nonce": "n", "s": "s"})
	if got != `{"s":"s","nonce":"n"}` {
		t.Fatalf("got %q", got)
	}
}

func TestMpcNetKillStringifyInvalidBytesBecomeReplacement(t *testing.T) {
	got, err := MpcStringify("a\xffb\xed\xa0\x80")
	if err != nil || got != `"a�b���"` {
		t.Fatalf("got %q %v", got, err)
	}
}

// A parsed frame keeps the member order its peer wrote, inside arrays as well.
func TestMpcNetKillParsedFrameKeepsMemberOrderInsideArrays(t *testing.T) {
	text := `{"z":[{"b":1,"a":2},[{"y":1,"x":2}]],"a":0}`
	o := mpcParseObject([]byte(text))
	if o == nil {
		t.Fatal("parse failed")
	}
	got, err := MpcStringify(o)
	if err != nil || got != text {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestMpcNetKillPeekVersionRefusal(t *testing.T) {
	v, ok := MpcPeekVersion([]byte("not json"))
	if v != 0 || ok {
		t.Fatalf("got %d %v", v, ok)
	}
	if v, ok := MpcPeekVersion([]byte(`{"v":2}`)); v != 2 || !ok {
		t.Fatalf("got %d %v", v, ok)
	}
	for _, body := range []string{`{"v":-Infinity}`, `{"v":1.5}`, `{"v":"2"}`, `{"v":-0}`} {
		if v, ok := MpcPeekVersion([]byte(body)); ok || v != 0 {
			t.Fatalf("%s: got %d %v", body, v, ok)
		}
	}
}

func TestMpcNetKillPaParseShortInput(t *testing.T) {
	one := []*big.Int{big.NewInt(1)}
	for _, off := range []int{-1, 1, 5} {
		if _, err := MpcPaParse(one, off, 0, 2, false); err == nil || err.Error() != "paParse: short input" {
			t.Fatalf("off %d untagged: %v", off, err)
		}
	}
	if pa, err := MpcPaParse(one, 0, 0, 2, false); err != nil || pa.X.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("an in-range untagged read: %v", err)
	}
	// tagged width for n = 2 is 3
	if _, err := MpcPaParse(one, 0, 0, 2, true); err == nil || err.Error() != "paParse: short input" {
		t.Fatalf("tagged too short: %v", err)
	}
	three := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}
	if _, err := MpcPaParse(three, 1, 0, 2, true); err == nil {
		t.Fatal("a tagged read that runs past the end is refused")
	}
	if pa, err := MpcPaParse(three, 0, 0, 2, true); err != nil || len(pa.Tag) != 2 || len(pa.Key) != 2 {
		t.Fatalf("an exact-fit tagged read: %v", err)
	}
}

func TestMpcNetKillUnb64Length(t *testing.T) {
	s := MpcB64([]byte{1, 2})
	if _, err := MpcUnb64(s, 0); err == nil || err.Error() != "bad length" {
		t.Fatalf("n = 0 means exactly zero bytes: %v", err)
	}
	if b, err := MpcUnb64(s, 2); err != nil || len(b) != 2 {
		t.Fatalf("exact length: %v", err)
	}
	if b, err := MpcUnb64(s, -1); err != nil || len(b) != 2 {
		t.Fatalf("any length: %v", err)
	}
	if _, err := MpcUnb64(s, 3); err == nil {
		t.Fatal("wrong length")
	}
}

func TestMpcNetKillSideParseStrictness(t *testing.T) {
	if _, err := mpcSideParse("not a list", 0, nil); err == nil || err.Error() != "bad peer table" {
		t.Fatalf("a non-list table with no peers is refused: %v", err)
	}
	ok, err := mpcSideParse([]any{[]any{1.0, []any{}}}, 0, []int{1})
	if err != nil || len(ok) != 1 || ok[0].Peer != 1 {
		t.Fatalf("a good entry: %v %v", ok, err)
	}
	for _, c := range []struct {
		id    any
		peers []int
	}{
		{nil, []int{0}}, {true, []int{0}}, {"1", []int{1}}, {1.5, []int{1}}, {1e9, []int{1000000000}}, {-1e9, []int{-1000000000}},
	} {
		if _, err := mpcSideParse([]any{[]any{c.id, []any{}}}, 0, c.peers); err == nil || err.Error() != "bad peer entry" {
			t.Fatalf("peer id %v: %v", c.id, err)
		}
	}
}

func mpcKillSlot(recv, rho map[int]int64, z int64) MpcSlotDisclosure {
	side := func(m map[int]int64) []MpcPeerEntry {
		out := []MpcPeerEntry{}
		for p := 0; p < 3; p++ {
			if v, has := m[p]; has {
				out = append(out, MpcPeerEntry{p, []*big.Int{big.NewInt(v)}})
			}
		}
		return out
	}
	return MpcSlotDisclosure{Bits: []int{0}, Y: big.NewInt(0), Z: big.NewInt(z), Recv: side(recv), Rho: side(rho)}
}

func TestMpcNetKillAuditFindsPairAfterTheAuditedParty(t *testing.T) {
	gadget := []*big.Int{big.NewInt(1)}
	zero := func(ps ...int) map[int]int64 {
		m := map[int]int64{}
		for _, p := range ps {
			m[p] = 0
		}
		return m
	}
	all := map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(zero(1, 2), zero(1, 2), 0)},
		1: {mpcKillSlot(map[int]int64{0: 0, 2: 5}, zero(0, 2), 5)}, // 1 says it received 5 from 2
		2: {mpcKillSlot(zero(0, 1), zero(0, 1), 0)},                // 2 says it sent 0 to 1
	}
	res, err := MpcAuditDisclosures(all, gadget)
	if err != nil || len(res.SelfBad) != 0 || len(res.PairBad) != 1 || res.PairBad[0] != [2]int{1, 2} {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestMpcNetKillAuditRefusals(t *testing.T) {
	gadget := []*big.Int{big.NewInt(1)}
	zero := map[int]int64{1: 0}
	zero0 := map[int]int64{0: 0}
	if _, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(nil, zero, 0)}, 1: {mpcKillSlot(zero0, zero0, 0)},
	}, gadget); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("own side misses the peer: %v", err)
	}
	if _, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(zero, zero, 0), mpcKillSlot(zero, zero, 0)}, 1: {mpcKillSlot(zero0, zero0, 0)},
	}, gadget); err == nil || err.Error() != "audit: slot count mismatch" {
		t.Fatalf("a missing slot: %v", err)
	}
	noRho := mpcKillSlot(zero0, nil, 0)
	if _, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(zero, zero, 0)}, 1: {noRho},
	}, gadget); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("the peer's rho table misses us: %v", err)
	}
	shortRho := mpcKillSlot(zero0, zero0, 0)
	shortRho.Rho = []MpcPeerEntry{{0, []*big.Int{}}}
	if _, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(zero, zero, 0)}, 1: {shortRho},
	}, gadget); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("the peer's rho row is shorter than the gadget: %v", err)
	}
	shortRecv := mpcKillSlot(zero, zero, 0)
	shortRecv.Recv = []MpcPeerEntry{{1, []*big.Int{}}}
	if _, err := MpcAuditDisclosures(map[int][]MpcSlotDisclosure{
		0: {shortRecv}, 1: {mpcKillSlot(zero0, zero0, 0)},
	}, gadget); err == nil || err.Error() != "audit: disclosure misses a peer" {
		t.Fatalf("our recv row is shorter than the gadget: %v", err)
	}
}

func TestMpcNetKillDisclosureCommitRefusesUnstringifiable(t *testing.T) {
	got, err := MpcDisclosureCommit("sid", 0, 0, 1, "n", struct{}{})
	if err == nil || got != "" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, err := MpcDisclosureCommit("sid", 0, 0, 1, "n", []any{}); err != nil || len(got) != 64 {
		t.Fatalf("got %q %v", got, err)
	}
}
