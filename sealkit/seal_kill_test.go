package sealkit

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// envelope builds a well-formed SEAL stream header of n bytes (n >= 16) with a zero body.
func envelope(n int) []byte {
	b := make([]byte, n)
	b[0], b[1], b[2] = 0x5e, 0xa1, 16
	binary.LittleEndian.PutUint64(b[8:16], uint64(n))
	return b
}

func TestScopeClosesEveryHandleInReverseOrderOnce(t *testing.T) {
	s := &scope{}
	var order []int
	for i := 0; i < 3; i++ {
		i := i
		s.add(func() { order = append(order, i) })
	}
	s.close()
	if len(order) != 3 || order[0] != 2 || order[1] != 1 || order[2] != 0 {
		t.Fatalf("close order %v, want [2 1 0]", order)
	}
	if len(s.fns) != 0 {
		t.Fatal("close must clear the handle list")
	}
	s.close()
	if len(order) != 3 {
		t.Fatalf("a second close must release nothing, got %v", order)
	}
}

func TestAssertSealBlobEnvelopeChecks(t *testing.T) {
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	if _, err := AssertSealBlob(enc(envelope(16)), "x"); err != nil {
		t.Fatalf("a 16-byte envelope must be accepted: %v", err)
	}
	for _, c := range []byte{0, 1, 2} {
		b := envelope(32)
		b[5] = c
		if _, err := AssertSealBlob(enc(b), "x"); err != nil {
			t.Fatalf("compression mode %d must be accepted: %v", c, err)
		}
	}
	for name, mut := range map[string]func(b []byte){
		"magic0": func(b []byte) { b[0] ^= 1 },
		"magic1": func(b []byte) { b[1] ^= 1 },
		"hdrsz":  func(b []byte) { b[2] = 15 },
		"compr":  func(b []byte) { b[5] = 3 },
		"res6":   func(b []byte) { b[6] = 1 },
		"res7":   func(b []byte) { b[7] = 1 },
	} {
		b := envelope(32)
		mut(b)
		if _, err := AssertSealBlob(enc(b), "x"); err == nil || !strings.Contains(err.Error(), "bad header") {
			t.Errorf("%s: want a bad header refusal, got %v", name, err)
		}
	}
	for name, blob := range map[string]string{
		"shorter than 24":   strings.Repeat("A", 20),
		"not a multiple":    strings.Repeat("A", 25),
		"bad alphabet":      strings.Repeat("A", 23) + "!",
		"padding in middle": strings.Repeat("A", 20) + "AA=A",
	} {
		if _, err := AssertSealBlob(blob, "x"); err == nil || !strings.Contains(err.Error(), "bad encoding") {
			t.Errorf("%s: want a bad encoding refusal, got %v", name, err)
		}
	}
	if _, err := AssertSealBlob(enc(append(envelope(32), 0)), "x"); err == nil || !strings.Contains(err.Error(), "truncated or padded") {
		t.Errorf("a size mismatch must be refused, got %v", err)
	}
}

func TestRequirePolicyBoundsAreExact(t *testing.T) {
	const bound = 536846336
	mk := func(budget, w0 int64) *Policy {
		p := &Policy{Scale: 1, Dim: 6, WeightsScaled: make([]int64, 6), KappaWeightsScaled: make([]int64, 6), BudgetScaled: budget}
		p.WeightsScaled[0] = w0
		return p
	}
	for _, p := range []*Policy{mk(bound-1, 0), mk(-(bound - 1), 0), mk(0, bound-1), mk(0, -(bound - 1))} {
		if err := RequirePolicy(p); err != nil {
			t.Errorf("coefficient inside the bound refused: %v", err)
		}
	}
	for _, p := range []*Policy{mk(bound, 0), mk(-bound, 0), mk(0, bound), mk(0, -bound)} {
		if err := RequirePolicy(p); err == nil || !strings.Contains(err.Error(), "SignedBound") {
			t.Errorf("coefficient at the bound accepted: %v", err)
		}
	}
	if err := RequirePolicy(mk(0, 0)); err != nil {
		t.Errorf("scale 1 must be accepted: %v", err)
	}
}

func TestSerializationCompressionModes(t *testing.T) {
	keys, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	mode := func(blob string) byte {
		b, err := AssertSealBlob(blob, "blob")
		if err != nil {
			t.Fatal(err)
		}
		return b[5]
	}
	enc, err := EncryptRiskInputs(keys.PublicKey, []int64{1, 2, 3, 4, 5, 6})
	if err != nil {
		t.Fatal(err)
	}
	if mode(keys.SecretKey) != 2 || mode(keys.PublicKey) != 2 || mode(enc) != 2 {
		t.Fatal("generated objects must be saved zstd-compressed")
	}
	canon, err := CanonicalCipher(enc)
	if err != nil {
		t.Fatal(err)
	}
	if mode(canon) != 0 {
		t.Fatal("the canonical form must be uncompressed")
	}
}

func evalKeysOf(k *Keyset) *EvalKeys {
	return &EvalKeys{PublicKey: k.PublicKey, RelinKeys: k.RelinKeys, GaloisKeys: k.GaloisKeys}
}

func TestEvalRefusesKeysThatCannotRotate(t *testing.T) {
	keys, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncryptRiskInputs(keys.PublicKey, []int64{1, 2, 3, 4, 5, 6})
	if err != nil {
		t.Fatal(err)
	}
	// relinearization keys load as key-switching keys but hold no Galois elements
	ek := &EvalKeys{PublicKey: keys.PublicKey, RelinKeys: keys.RelinKeys, GaloisKeys: keys.RelinKeys}
	if _, err := EvalRiskGate(ek, enc, makePolicy(1, 0.6)); err == nil || !strings.Contains(err.Error(), "RotateColumns") {
		t.Fatalf("want a RotateColumns failure, got %v", err)
	}
	// all-zero weights skip the rotation, so the kappa dot product is the one that fails
	zw := &Policy{Scale: 1000, Dim: 6, WeightsScaled: make([]int64, 6), KappaWeightsScaled: []int64{1, 0, 0, 0, 0, 0}, BudgetScaled: 1}
	if g, err := EvalRiskGate(ek, enc, zw); err == nil || g != nil || !strings.Contains(err.Error(), "RotateColumns") {
		t.Fatalf("want a RotateColumns failure from the kappa product, got %v %v", g, err)
	}
	if _, err := EvalRiskGate(nil, enc, makePolicy(1, 0.6)); err == nil {
		t.Fatal("nil keys accepted")
	}
}

func TestDecryptVerdictClampsAndAdmitsAtZeroSlack(t *testing.T) {
	keys, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	run := func(p *Policy, x []int64) *Verdict {
		enc, err := EncryptRiskInputs(keys.PublicKey, x)
		if err != nil {
			t.Fatal(err)
		}
		g, err := EvalRiskGate(evalKeysOf(keys), enc, p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := DecryptVerdict(keys.SecretKey, g.EncRiskRaw, g.EncSlack, p)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	x := []int64{5, 0, 0, 0, 0, 0}
	z := func() []int64 { return make([]int64, 6) }
	// raw = 15 exceeds Scale^2 = 1: clamped to the cap
	hi := &Policy{Scale: 1, Dim: 6, WeightsScaled: []int64{3, 0, 0, 0, 0, 0}, KappaWeightsScaled: z(), BudgetScaled: 0}
	if v := run(hi, x); v.RScaled != 1 {
		t.Errorf("RScaled %d, want the cap 1", v.RScaled)
	}
	// raw = -15 is clamped to zero
	lo := &Policy{Scale: 1000, Dim: 6, WeightsScaled: []int64{-3, 0, 0, 0, 0, 0}, KappaWeightsScaled: z(), BudgetScaled: 0}
	if v := run(lo, x); v.RScaled != 0 {
		t.Errorf("RScaled %d, want 0", v.RScaled)
	}
	// slack exactly zero admits, one below refuses
	at := &Policy{Scale: 1000, Dim: 6, WeightsScaled: z(), KappaWeightsScaled: []int64{3, 0, 0, 0, 0, 0}, BudgetScaled: 15}
	if v := run(at, x); v.Slack != 0 || !v.Admit {
		t.Errorf("zero slack must admit: %+v", v)
	}
	below := *at
	below.BudgetScaled = 14
	if v := run(&below, x); v.Slack != -1 || v.Admit {
		t.Errorf("negative slack must refuse: %+v", v)
	}
}

func TestEveryBlobArgumentIsLoadedAndRefusedWhenMalformed(t *testing.T) {
	keys, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncryptRiskInputs(keys.PublicKey, []int64{1, 2, 3, 4, 5, 6})
	if err != nil {
		t.Fatal(err)
	}
	p := makePolicy(1, 0.6)
	g, err := EvalRiskGate(evalKeysOf(keys), enc, p)
	if err != nil {
		t.Fatal(err)
	}
	bad := "x"
	if out, err := EncryptRiskInputs(bad, []int64{0, 0, 0, 0, 0, 0}); err == nil || out != "" || !strings.Contains(err.Error(), "publicKey") {
		t.Errorf("encrypt: bad public key accepted: %q %v", out, err)
	}
	if out, err := EncryptRiskInputs(keys.PublicKey, []int64{0, 0, 0, 0, 0}); err == nil || out != "" {
		t.Errorf("encrypt: short input accepted: %q", out)
	}
	if out, err := EncryptRiskInputs(keys.PublicKey, []int64{0, 0, 0, 0, 0, 536846336}); err == nil || out != "" {
		t.Errorf("encrypt: input at the signed bound accepted: %q", out)
	}
	if out, err := EncryptRiskInputs(keys.PublicKey, []int64{-1, 0, 0, 0, 0, 0}); err == nil || out != "" {
		t.Errorf("encrypt: negative input accepted: %q", out)
	}
	if _, err := EncryptRiskInputs(keys.PublicKey, []int64{0, 0, 0, 0, 0, 536846335}); err != nil {
		t.Errorf("encrypt: input below the signed bound refused: %v", err)
	}
	for name, ek := range map[string]*EvalKeys{
		"galoisKeys": {PublicKey: keys.PublicKey, RelinKeys: keys.RelinKeys, GaloisKeys: bad},
		"publicKey":  {PublicKey: bad, RelinKeys: keys.RelinKeys, GaloisKeys: keys.GaloisKeys},
	} {
		if _, err := EvalRiskGate(ek, enc, p); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("eval: bad %s: %v", name, err)
		}
	}
	if _, err := EvalRiskGate(evalKeysOf(keys), bad, p); err == nil || !strings.Contains(err.Error(), "encInputs") {
		t.Errorf("eval: bad ciphertext: %v", err)
	}
	if _, err := EvalRiskGate(evalKeysOf(keys), enc, nil); err == nil {
		t.Error("eval: nil policy accepted")
	}
	for name, a := range map[string][3]string{
		"secretKey":  {bad, g.EncRiskRaw, g.EncSlack},
		"encRiskRaw": {keys.SecretKey, bad, g.EncSlack},
		"encSlack":   {keys.SecretKey, g.EncRiskRaw, bad},
	} {
		if _, err := DecryptVerdict(a[0], a[1], a[2], p); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("decrypt: bad %s: %v", name, err)
		}
	}
	if _, err := DecryptVerdict(keys.SecretKey, g.EncRiskRaw, g.EncSlack, nil); err == nil {
		t.Error("decrypt: nil policy accepted")
	}
	if out, err := CanonicalCipher(bad); err == nil || out != "" {
		t.Errorf("canonical: bad blob accepted: %q", out)
	}
	if _, err := CanonicalCipher(enc); err != nil {
		t.Errorf("canonical: good blob refused: %v", err)
	}
}
