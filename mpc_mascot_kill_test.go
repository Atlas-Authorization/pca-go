package pca

import (
	"errors"
	"math/big"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestMpcMascotKillAbortMessage(t *testing.T) {
	a := newMpcOfflineCheatingAbort("m", []int{2, 0})
	if a.Error() != "m; offline OT transcript names party 2, 0" || !reflect.DeepEqual(a.Blamed, []int{2, 0}) {
		t.Fatalf("got %q %v", a.Error(), a.Blamed)
	}
	if b := newMpcOfflineCheatingAbort("m", nil); b.Error() != "m" || len(b.Blamed) != 0 {
		t.Fatalf("got %q", b.Error())
	}
}

func TestMpcMascotKillUnseededUsesSecureRng(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := o.rng.(MpcSecureFieldRng); !ok || o.deterministic || o.seed.Cmp(big.NewInt(0xabcdef12345)) != 0 {
		t.Fatalf("unseeded provider must use the secure rng, got %T", o.rng)
	}
	p, err := MpcMakeNoDealerOffline(2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.keyShares[0][0].Cmp(p.keyShares[0][0]) == 0 {
		t.Fatal("two unseeded providers drew the same key share")
	}
}

func TestMpcMascotKillMacKeyBounds(t *testing.T) {
	for _, k := range []int{1, 16} {
		if _, err := MpcMakeNoDealerOffline(1, big.NewInt(1), &MpcNoDealerOptions{MacKeys: &k}); err != nil {
			t.Fatalf("macKeys %d: %v", k, err)
		}
	}
	for _, k := range []int{0, 17} {
		if _, err := MpcMakeNoDealerOffline(1, big.NewInt(1), &MpcNoDealerOptions{MacKeys: &k}); err == nil ||
			err.Error() != "NoDealerOffline: macKeys must be an integer in [1, 16]" {
			t.Fatalf("macKeys %d: %v", k, err)
		}
	}
}

func TestMpcMascotKillChannelSeedMixAndCache(t *testing.T) {
	seed := big.NewInt(777)
	o, err := MpcMakeNoDealerOffline(3, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := o.channel(1, 2)
	if o.channel(1, 2) != ch {
		t.Fatal("a channel must be cached per ordered pair")
	}
	mixI := new(big.Int).Mul(big.NewInt(2), mpcMustHex("100000001b3"))
	mixJ := new(big.Int).Mul(big.NewInt(3), mpcMustHex("1000000000"))
	want := NewMpcOtChannel(MpcOtRandomFromSeed(new(big.Int).Xor(new(big.Int).Xor(seed, mixI), mixJ)), nil, nil)
	bits := []int{1, 0, 1, 1}
	m0 := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	m1 := []*big.Int{big.NewInt(5), big.NewInt(6), big.NewInt(7), big.NewInt(8)}
	a, err := ch.Extend(bits, m0, m1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := want.Extend(bits, m0, m1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("channel randomness is not the seed mixed with (i+1) and (j+1)")
	}
}

func TestMpcMascotKillMustHex(t *testing.T) {
	if mpcMustHex("100000001b3").Cmp(big.NewInt(0x100000001b3)) != 0 || mpcMustHex("ff").Int64() != 255 {
		t.Fatal("mpcMustHex must parse base 16")
	}
}

func TestMpcMascotKillMulBatchLengthChecks(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(2, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	ok := []mpcOperand{{plain: big.NewInt(1)}, {plain: big.NewInt(2)}}
	okY := []*big.Int{big.NewInt(1), big.NewInt(2)}
	for name, r := range map[string]mpcMulReq{
		"x short": {ok[:1], okY},
		"y short": {ok, okY[:1]},
		"y long":  {ok, append(append([]*big.Int{}, okY...), big.NewInt(3))},
	} {
		if _, err := o.mulBatch([]mpcMulReq{r}); err == nil || err.Error() != "otShareMultiply: wrong length" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestMpcMascotKillAttributeBlamesBadOtSender(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(5), nil)
	if err != nil {
		t.Fatal(err)
	}
	abort := &MpcMacCheckAbort{"x"}
	if e := o.attribute(abort); len(e.(*MpcOfflineCheatingAbort).Blamed) != 0 {
		t.Fatal("no log, no claims: nobody is blamed")
	}
	o.log = &[]mpcOtRecord{
		{sender: 1, msg0: []*big.Int{big.NewInt(1)}, msg1: []*big.Int{big.NewInt(2)}, received: []*big.Int{big.NewInt(1)}},
		{sender: 2, msg0: []*big.Int{big.NewInt(1)}, msg1: []*big.Int{big.NewInt(2)}, received: []*big.Int{big.NewInt(2)}},
		{sender: 0, msg0: []*big.Int{big.NewInt(1)}, msg1: []*big.Int{big.NewInt(2)}, received: []*big.Int{big.NewInt(9)}},
	}
	e := o.attribute(abort).(*MpcOfflineCheatingAbort)
	if !reflect.DeepEqual(e.Blamed, []int{0}) || !strings.HasSuffix(e.Error(), "names party 0") {
		t.Fatalf("blamed %v, %q", e.Blamed, e.Error())
	}
}

func TestMpcMascotKillInputConsistencyTamper(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(11), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.CheckInputConsistency(nil); err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.CheckInputConsistency([]MpcAuthSV{in}); err != nil {
		t.Fatalf("honest single input: %v", err)
	}
	bad := MpcAuthSV{Value: append([]*big.Int{}, in.Value...), Mac: in.Mac}
	bad.Value[0] = MpcFAdd(bad.Value[0], big.NewInt(1))
	err = o.CheckInputConsistency([]MpcAuthSV{bad})
	var ab *MpcMacCheckAbort
	if !errors.As(err, &ab) {
		t.Fatalf("a single tampered input must abort, got %v", err)
	}
}

// zeroCombinerRng is real randomness except that the second and later draws made directly by CheckInputConsistency are zero.
type zeroCombinerRng struct {
	real  MpcFieldSource
	n     int
	calls int
}

func (z *zeroCombinerRng) Next() *big.Int {
	pc, _, _, _ := runtimeCaller1()
	if strings.HasSuffix(pc, ".CheckInputConsistency") {
		z.calls++
		if z.calls > z.n {
			return new(big.Int)
		}
	}
	return z.real.Next()
}

func TestMpcMascotKillInputConsistencyZeroCoefficient(t *testing.T) {
	o, err := MpcMakeNoDealerOffline(3, big.NewInt(13), nil)
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.AuthInput(big.NewInt(42), 1)
	if err != nil {
		t.Fatal(err)
	}
	bad := MpcAuthSV{Value: append([]*big.Int{}, in.Value...), Mac: in.Mac}
	bad.Value[0] = MpcFAdd(bad.Value[0], big.NewInt(1))
	o.rng = &zeroCombinerRng{real: o.rng, n: o.n}
	var ab *MpcMacCheckAbort
	if err := o.CheckInputConsistency([]MpcAuthSV{bad}); !errors.As(err, &ab) {
		t.Fatalf("a zero coefficient must be replaced by 1 so the input is still checked, got %v", err)
	}
}

// runtimeCaller1 names the function that called the caller of runtimeCaller1.
func runtimeCaller1() (string, string, int, bool) {
	pc, file, line, ok := runtime.Caller(2)
	return runtime.FuncForPC(pc).Name(), file, line, ok
}
