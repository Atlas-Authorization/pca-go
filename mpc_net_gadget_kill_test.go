package pca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMpcAsSignedShapes(t *testing.T) {
	v := strings.Repeat("a", 64)
	s := strings.Repeat("b", 16)
	if m, ok := mpcAsSigned(map[string]any{"v": v, "s": s}); !ok || m.v != v || m.s != s {
		t.Fatalf("valid refused: %v %v", m, ok)
	}
	if _, ok := mpcAsSigned(map[string]any{"v": v, "s": strings.Repeat("b", 200)}); !ok {
		t.Fatal("a 200-digit signature must be accepted")
	}
	bad := []any{
		"x", nil, []any{},
		map[string]any{"s": s},
		map[string]any{"v": v},
		map[string]any{"v": 5, "s": s},
		map[string]any{"v": v, "s": 5},
		map[string]any{"v": strings.Repeat("a", 63), "s": s},
		map[string]any{"v": strings.Repeat("A", 64), "s": s},
		map[string]any{"v": v, "s": strings.Repeat("b", 15)},
		map[string]any{"v": v, "s": strings.Repeat("b", 201)},
		map[string]any{"v": v, "s": strings.Repeat("B", 16)},
	}
	for i, x := range bad {
		if m, ok := mpcAsSigned(x); ok || m != (mpcSigned{}) {
			t.Fatalf("case %d accepted: %v", i, x)
		}
	}
}

type gdFix struct {
	sess  string
	keys  []*ecdsa.PrivateKey
	seeds [][]byte
	n, id int
}

func newGdFix(t *testing.T, id, n int) *gdFix {
	t.Helper()
	f := &gdFix{sess: "sess", n: n, id: id}
	for p := 0; p < n; p++ {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, k)
		f.seeds = append(f.seeds, bytes.Repeat([]byte{byte(p + 1)}, 32))
	}
	return f
}

func (f *gdFix) mesh() *MpcMesh {
	pub := map[int]*ecdsa.PublicKey{}
	for p, k := range f.keys {
		if p != f.id {
			pub[p] = &k.PublicKey
		}
	}
	return &MpcMesh{cfg: MpcMeshConfig{SessionID: f.sess}, selfID: f.id, sigKey: f.keys[f.id], pubKeys: pub}
}

func (f *gdFix) signed(round string, p int, value string) map[string]any {
	st, _ := MpcGadgetStatement(f.sess, round, p, value)
	h := sha256.Sum256(st)
	sig, _ := ecdsa.SignASN1(rand.Reader, f.keys[p], h[:])
	return map[string]any{"v": value, "s": hex.EncodeToString(sig)}
}

func (f *gdFix) commit(p int) map[string]any {
	return f.signed("gd-c", p, MpcGadgetCommit(f.sess, p, f.seeds[p]))
}
func (f *gdFix) open(p int) map[string]any { return f.signed("gd-o", p, hex.EncodeToString(f.seeds[p])) }

func (f *gdFix) echo(p int) []any {
	out := []any{}
	for j := 0; j < f.n; j++ {
		if j != f.id && j != p {
			out = append(out, map[string]any{"j": float64(j), "c": f.commit(j), "o": f.open(j)})
		}
	}
	return out
}

// run drives mpcAgreeGadgetSeeds with honest peers; mut may replace what peer p sends in round rd.
func (f *gdFix) run(mut func(rd string, p int, raw any) any) ([][]byte, error, []string) {
	var rounds []string
	ex := func(rd string, mine func(int) any, parse mpcParse, _ time.Duration) (map[int]any, error) {
		rounds = append(rounds, rd)
		out := map[int]any{}
		for p := 0; p < f.n; p++ {
			if p == f.id {
				continue
			}
			var raw any
			switch rd {
			case "gd-c":
				raw = f.commit(p)
			case "gd-o":
				raw = f.open(p)
			default:
				raw = f.echo(p)
			}
			if mut != nil {
				raw = mut(rd, p, raw)
			}
			v, err := parse(p, raw)
			if err != nil {
				return nil, err
			}
			out[p] = v
		}
		return out, nil
	}
	bad := func(p int, s string) error { return fmt.Errorf("bad:%d:%s", p, s) }
	seeds, err := mpcAgreeGadgetSeeds(f.mesh(), f.id, f.n, ex, bad)
	return seeds, err, rounds
}

func (f *gdFix) wantSeeds(t *testing.T, seeds [][]byte) {
	t.Helper()
	if len(seeds) != f.n {
		t.Fatalf("got %d seeds", len(seeds))
	}
	for p, s := range seeds {
		if p == f.id {
			if len(s) != 32 {
				t.Fatalf("own seed %x", s)
			}
		} else if !bytes.Equal(s, f.seeds[p]) {
			t.Fatalf("seed %d = %x", p, s)
		}
	}
}

func hasRound(rounds []string, r string) bool {
	for _, x := range rounds {
		if x == r {
			return true
		}
	}
	return false
}

func TestMpcAgreeGadgetSeedsTwoPartiesNoEcho(t *testing.T) {
	f := newGdFix(t, 0, 2)
	seeds, err, rounds := f.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.wantSeeds(t, seeds)
	if hasRound(rounds, "gd-e") {
		t.Fatalf("two parties echo: %v", rounds)
	}
}

func TestMpcAgreeGadgetSeedsThreePartiesEcho(t *testing.T) {
	for id := 0; id < 3; id++ {
		f := newGdFix(t, id, 3)
		seeds, err, rounds := f.run(nil)
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		f.wantSeeds(t, seeds)
		if !hasRound(rounds, "gd-e") {
			t.Fatalf("id %d: no echo round: %v", id, rounds)
		}
	}
}

func TestMpcAgreeGadgetSeedsOpeningMustMatchCommitment(t *testing.T) {
	f := newGdFix(t, 0, 2)
	_, err, _ := f.run(func(rd string, p int, raw any) any {
		if rd == "gd-o" {
			return f.signed("gd-o", p, hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32)))
		}
		return raw
	})
	if err == nil || strings.HasPrefix(err.Error(), "bad:") {
		t.Fatalf("a mismatching opening was not an abort: %v", err)
	}
}

func TestMpcAgreeGadgetSeedsRejectsBadEchoEntries(t *testing.T) {
	f := newGdFix(t, 1, 3) // peer 2 echoes party 0 (expected j = 0)
	junk := map[string]any{"v": "zz", "s": "zz"}
	cases := map[string]func(e map[string]any){
		"j not a number": func(e map[string]any) { e["j"] = "zero" },
		"j wrong":        func(e map[string]any) { e["j"] = float64(2) },
		"bad c":          func(e map[string]any) { e["c"] = junk },
		"bad o":          func(e map[string]any) { e["o"] = junk },
	}
	for name, edit := range cases {
		_, err, _ := f.run(func(rd string, p int, raw any) any {
			if rd == "gd-e" && p == 2 {
				edit(raw.([]any)[0].(map[string]any))
			}
			return raw
		})
		if err == nil || err.Error() != "bad:2:bad gadget echo entry" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	_, err, _ := f.run(func(rd string, p int, raw any) any {
		if rd == "gd-e" && p == 2 {
			return []any{}
		}
		return raw
	})
	if err == nil || err.Error() != "bad:2:bad gadget echo" {
		t.Fatalf("short echo: %v", err)
	}
}

// The disclosure exchange: a peer's deadline must be the agreed one, and the verified disclosures of the others come back.
func TestMpcExchangeDisclosuresDeadlineAndResult(t *testing.T) {
	const sid, dl = "sess", 100
	nonce := strings.Repeat("c", 64)
	wire := []any{}
	commit, err := MpcDisclosureCommit(sid, 1, 0, dl, nonce, wire)
	if err != nil {
		t.Fatal(err)
	}
	run := func(d float64) (map[int][]MpcSlotDisclosure, error) {
		ex := func(rd string, mine func(int) any, parse mpcParse, _ time.Duration) (map[int]any, error) {
			var raw any
			if rd == "forensic-c" {
				raw = map[string]any{"c": commit, "d": d}
			} else {
				raw = map[string]any{"w": wire, "nonce": nonce}
			}
			v, err := parse(1, raw)
			if err != nil {
				return nil, err
			}
			return map[int]any{1: v}, nil
		}
		return mpcExchangeDisclosures(sid, 0, 2, 0, nil, 0, 0, dl, ex, func(p int, s string) error { return errors.New(s) })
	}
	out, err := run(dl)
	if err != nil {
		t.Fatal(err)
	}
	if got, has := out[1]; !has || got == nil || len(got) != 0 {
		t.Fatalf("out %v", out)
	}
	if _, err := run(dl + 1); err == nil || !strings.Contains(err.Error(), "forensic deadline differs") {
		t.Fatalf("a different deadline was accepted: %v", err)
	}
}
