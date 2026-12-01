package blstkit

import (
	"bytes"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	blst "github.com/supranational/blst/bindings/go"
)

// afQueue serves a fixed list of chunks, one per Read, and records each requested size.
type afQueue struct {
	chunks [][]byte
	sizes  []int
}

// Read never errors: Go's crypto/rand.Read crashes the process on a reader error, so a size mismatch shows up as a wrong value.
func (q *afQueue) Read(p []byte) (int, error) {
	q.sizes = append(q.sizes, len(p))
	for i := range p {
		p[i] = 1
	}
	if len(q.chunks) > 0 {
		copy(p, q.chunks[0])
		q.chunks = q.chunks[1:]
	}
	return len(p), nil
}

func TestAbeFameKillRandomScalar(t *testing.T) {
	old := crand.Reader
	defer func() { crand.Reader = old }()

	c2 := make([]byte, 48)
	for i := range c2 {
		c2[i] = byte(i + 1)
	}
	q := &afQueue{chunks: [][]byte{make([]byte, 48), c2}}
	crand.Reader = q
	got, err := abeRandomScalar()
	if err != nil {
		t.Fatal(err)
	}
	if want := fr(new(big.Int).SetBytes(c2)); got.Cmp(want) != 0 {
		t.Fatalf("scalar = %v, want %v (a zero draw must be redrawn)", got, want)
	}
	if len(q.sizes) != 2 || q.sizes[0] != 48 || q.sizes[1] != 48 {
		t.Fatalf("draw sizes %v", q.sizes)
	}
}

func TestAbeFameKillU32(t *testing.T) {
	if got := u32(0x01020304); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatalf("u32 = %x", got)
	}
	if got := u32(0); !bytes.Equal(got, make([]byte, 4)) {
		t.Fatalf("u32(0) = %x", got)
	}
	if got := u32(0xa0b0c0d0 & 0x7fffffff); !bytes.Equal(got, []byte{0x20, 0xb0, 0xc0, 0xd0}) {
		t.Fatalf("u32 = %x", got)
	}
}

func TestAbeFameKillKeyTermOracleError(t *testing.T) {
	boom := errors.New("boom")
	pow := [3]*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}
	for failAt := 0; failAt < 3; failAt++ {
		oracle := func(l int) (*blst.P1, error) {
			if l == failAt {
				return nil, boom
			}
			return abeG1, nil
		}
		if p, err := keyTerm(oracle, pow, big.NewInt(5), big.NewInt(7)); err != boom || p != nil {
			t.Fatalf("oracle failing at %d: %v %v", failAt, p, err)
		}
	}
}

func afFixture(t *testing.T, policy any, attrs ...string) (*fameMpk, *fameMsk, *abeTree, *fameKey) {
	t.Helper()
	mpk, msk := abeSeedMskRaw("kill9")
	tree, why := abeNormalizePolicy(policy)
	if why != "" {
		t.Fatal(why)
	}
	sigmas := make([]*big.Int, len(attrs))
	for i := range sigmas {
		sigmas[i] = abeSc("kill9/sg" + string(rune('a'+i)))
	}
	key, err := fameKeygen(msk, attrs, [2]*big.Int{abeSc("kill9/r1"), abeSc("kill9/r2")}, sigmas, abeSc("kill9/sgp"))
	if err != nil {
		t.Fatal(err)
	}
	return mpk, msk, tree, key
}

func afAnyOf() any {
	return map[string]any{"anyOf": []any{map[string]any{"attr": "a"}, map[string]any{"attr": "b"}}}
}

func TestAbeFameKillKeygenErrors(t *testing.T) {
	_, msk, _, _ := afFixture(t, afAnyOf(), "a")
	r := [2]*big.Int{big.NewInt(3), big.NewInt(4)}
	zero0 := *msk
	zero0.a = [2]*big.Int{new(big.Int), msk.a[1]}
	zero1 := *msk
	zero1.a = [2]*big.Int{msk.a[0], new(big.Int)}
	for name, m := range map[string]*fameMsk{"a1 = 0": &zero0, "a2 = 0": &zero1} {
		if k, err := fameKeygen(m, []string{"a"}, r, []*big.Int{big.NewInt(1)}, big.NewInt(2)); err == nil || k != nil || err.Error() != "bbs: inverse of zero" {
			t.Fatalf("%s: %v %v", name, k, err)
		}
	}
	k, err := fameKeygen(msk, []string{"a", "b"}, r, []*big.Int{big.NewInt(1)}, big.NewInt(2))
	if k != nil {
		t.Fatal("a key came out with a missing sigma")
	}
	bkErr(t, err, "fameKeygen: one sigma per attribute is required")
}

func TestAbeFameKillEncryptGTErrors(t *testing.T) {
	mpk, _, tree, _ := afFixture(t, afAnyOf(), "a")
	s := [2]*big.Int{big.NewInt(11), big.NewInt(12)}
	bad1, bad2 := *mpk, *mpk
	bad1.t1, bad2.t2 = nil, nil
	for name, m := range map[string]*fameMpk{"t1": &bad1, "t2": &bad2} {
		ct, k, err := fameEncrypt(m, tree, s)
		if ct != nil || k != nil {
			t.Fatalf("%s: output despite a bad GT element", name)
		}
		bkErr(t, err, "abe: GT exponentiation failed")
	}
	if _, k, err := fameEncrypt(mpk, tree, s); err != nil || len(k) != 576 {
		t.Fatalf("a good encrypt: %v", err)
	}
}

func TestAbeFameKillDecryptRowCount(t *testing.T) {
	mpk, _, tree, key := afFixture(t, afAnyOf(), "a", "b")
	ct, k, err := fameEncrypt(mpk, tree, [2]*big.Int{big.NewInt(21), big.NewInt(22)})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := fameDecrypt(key, tree, ct); !ok || !bytes.Equal(got, k) {
		t.Fatal("the reference decrypt must recover the key")
	}
	short := *ct
	short.rows = ct.rows[:1]
	long := *ct
	long.rows = append(append([]abeG1x3(nil), ct.rows...), ct.rows[0])
	for name, c := range map[string]*fameCt{"short": &short, "long": &long} {
		if got, ok := fameDecrypt(key, tree, c); ok || got != nil {
			t.Fatalf("%s ciphertext accepted", name)
		}
	}
}

func TestAbeFameKillLagrange(t *testing.T) {
	if lagrangeAtZero(nil) != nil || lagrangeAtZero([]*big.Int{}) != nil {
		t.Fatal("an empty set has no weights")
	}
	if lagrangeAtZero([]*big.Int{new(big.Int)}) != nil {
		t.Fatal("a zero point must be refused")
	}
	if lagrangeAtZero([]*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(1)}) != nil {
		t.Fatal("a repeated point must be refused")
	}
	if lagrangeAtZero([]*big.Int{big.NewInt(1), new(big.Int).Add(big.NewInt(1), BbsR)}) != nil {
		t.Fatal("points equal mod r must be refused")
	}
	got := lagrangeAtZero([]*big.Int{big.NewInt(1), big.NewInt(2)})
	if len(got) != 2 || got[0].Cmp(big.NewInt(2)) != 0 || got[1].Cmp(frSub(new(big.Int), big.NewInt(1))) != 0 {
		t.Fatalf("weights %v", got)
	}
}

func TestAbeFameKillPlanFor(t *testing.T) {
	leaf := func(a string) any { return map[string]any{"attr": a} }
	any3, _ := abeNormalizePolicy(map[string]any{"anyOf": []any{leaf("a"), leaf("b"), leaf("c")}})
	all := func(string) bool { return true }
	if p := planFor(any3, all, 0); p == nil || len(p.of) != 1 || p.of[0].sub.row != 0 || p.of[0].x.Int64() != 1 {
		t.Fatalf("a 1-of-3 plan must pick exactly the first child: %+v", p)
	}
	if p := planFor(any3, func(a string) bool { return a == "c" }, 0); p == nil || len(p.of) != 1 || p.of[0].sub.row != 2 || p.of[0].x.Int64() != 3 {
		t.Fatalf("only the last leaf is held: %+v", p)
	}
	two3, _ := abeNormalizePolicy(map[string]any{"threshold": json.Number("2"), "of": []any{leaf("a"), leaf("b"), leaf("c")}})
	if p := planFor(two3, all, 0); p == nil || len(p.of) != 2 || p.of[1].sub.row != 1 {
		t.Fatalf("a 2-of-3 plan must pick exactly two children: %+v", p)
	}
	if planFor(two3, func(a string) bool { return a == "a" }, 0) != nil {
		t.Fatal("one attribute cannot satisfy 2-of-3")
	}
}

func TestAbeFameKillPlanWeights(t *testing.T) {
	l0, l1 := &fplan{row: 0}, &fplan{row: 1}
	good := &fplan{gt: true, of: []fplanChild{{big.NewInt(1), l0}, {big.NewInt(2), l1}}}
	out := map[int]*big.Int{}
	if !planWeights(good, big.NewInt(1), out) || len(out) != 2 || out[0].Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("good plan: %v", out)
	}
	dup := &fplan{gt: true, of: []fplanChild{{big.NewInt(1), l0}, {big.NewInt(1), l1}}}
	if planWeights(dup, big.NewInt(1), map[int]*big.Int{}) {
		t.Fatal("a plan with repeated points must fail")
	}
	nested := &fplan{gt: true, of: []fplanChild{{big.NewInt(1), dup}}}
	if planWeights(nested, big.NewInt(1), map[int]*big.Int{}) {
		t.Fatal("a failing sub-plan must fail the whole plan")
	}
}
