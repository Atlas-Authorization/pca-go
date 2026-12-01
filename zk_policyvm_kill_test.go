package pca

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func zkKillSignals(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = fmt.Sprintf("p%d", i)
	}
	return out
}

// Each public signal decodes from its own slot of the v1 and the risk-bound layouts.
func TestZkDecodePublicLayouts(t *testing.T) {
	v1, err := DecodePolicyVmPublic(zkKillSignals(15))
	if err != nil {
		t.Fatal(err)
	}
	want1 := map[string]string{"r": "p6", "t": "p7", "admit": "p8", "allow": "p9", "now": "p10", "blast": "p11", "delegationDepth": "p12", "recentCount": "p13", "allocChild": "p14"}
	for k, w := range want1 {
		if v1[k] != w {
			t.Errorf("v1 %s = %v want %s", k, v1[k], w)
		}
	}
	if _, has := v1["riskHash"]; has {
		t.Error("v1 has a risk hash")
	}
	v2, err := DecodePolicyVmBoundPublic(zkKillSignals(17))
	if err != nil {
		t.Fatal(err)
	}
	want2 := map[string]string{"r": "p6", "t": "p7", "admit": "p8", "allow": "p11", "now": "p12", "blast": "p13", "delegationDepth": "p14", "recentCount": "p15", "allocChild": "p16"}
	for k, w := range want2 {
		if v2[k] != w {
			t.Errorf("v2 %s = %v want %s", k, v2[k], w)
		}
	}
	for k, w := range map[string][2]string{"actionHash": {"p0", "p1"}, "policyHash": {"p2", "p3"}, "planHash": {"p4", "p5"}, "riskHash": {"p9", "p10"}} {
		h, _ := v2[k].(map[string]any)
		if h["hi"] != w[0] || h["lo"] != w[1] {
			t.Errorf("v2 %s = %v want %v", k, h, w)
		}
	}
}

func TestZkCanonDecBelowGates(t *testing.T) {
	bound := new(big.Int).Exp(big.NewInt(10), big.NewInt(130), nil)
	for name, v := range map[string]any{"non-string": 5, "leading zero": "01", "too long": strings.Repeat("1", 121), "empty": "", "letters": "1a"} {
		if zkCanonDecBelow(v, bound) {
			t.Errorf("%s accepted", name)
		}
	}
	if !zkCanonDecBelow(strings.Repeat("1", 120), bound) || !zkCanonDecBelow("0", bound) || !zkCanonDecBelow("5", bound) {
		t.Error("a canonical decimal was refused")
	}
	if zkCanonDecBelow("10", big.NewInt(10)) || !zkCanonDecBelow("9", big.NewInt(10)) {
		t.Error("the bound is exclusive")
	}
}

func TestZkSameKeysRequiresEveryKey(t *testing.T) {
	if zkSameKeys(map[string]any{"a": 1, "c": 2}, "a", "b") {
		t.Error("a different key set matched")
	}
	if !zkSameKeys(map[string]any{"a": 1, "b": 2}, "a", "b") || zkSameKeys(map[string]any{"a": 1}, "a", "b") {
		t.Error("key set comparison")
	}
}

func TestZkStringToBigIntLiterals(t *testing.T) {
	for in, want := range map[string]int64{"0x1": 1, "0b1": 1, "0o7": 7, "0xAbF": 0xabf, "0xf": 15, "0XFF": 255, " 12 ": 12, "-5": -5, "+5": 5, "": 0} {
		got, err := zkStringToBigInt(in)
		if err != nil || got.Int64() != want {
			t.Errorf("%q: %v %v want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"++5", "-+5", "0x", "0b2", "0o8", "0xg", "1_0"} {
		if got, err := zkStringToBigInt(in); err == nil {
			t.Errorf("%q accepted as %v", in, got)
		}
	}
}

func TestZkBigIntConversions(t *testing.T) {
	if b, err := zkBigInt(false); err != nil || b.Sign() != 0 {
		t.Errorf("false: %v %v", b, err)
	}
	if b, err := zkBigInt(true); err != nil || b.Int64() != 1 {
		t.Errorf("true: %v %v", b, err)
	}
	for _, f := range []float64{math.Inf(1), math.Inf(-1), 1.5} {
		if b, err := zkBigInt(f); err == nil || b != nil {
			t.Errorf("%v accepted as %v", f, b)
		}
	}
	if b, err := zkBigInt(json.Number("12")); err != nil || b.Int64() != 12 {
		t.Errorf("12: %v %v", b, err)
	}
}

func TestZkErrorPathsReturnZero(t *testing.T) {
	if c, err := zkCodeFor("verb", 5, nil, false); err == nil || c != 0 {
		t.Errorf("non-string verb: %d %v", c, err)
	}
	for name, params := range map[string]map[string]any{"negative": {"x": json.Number("-1")}, "negative text": {"x": "-1"}, "list": {"x": []any{}}} {
		if v, err := zkParamScalar(params, "x"); err == nil || v != 0 {
			t.Errorf("%s: %d %v", name, v, err)
		}
	}
	if v, err := zkParamScalar(map[string]any{"y": 1}, "constructor"); err == nil || v != 0 {
		t.Errorf("object member: %d %v", v, err)
	}
}

func TestZkQuantizePlanSlots(t *testing.T) {
	got, err := QuantizePlanStruct(map[string]any{"verb": "v", "resource": "r", "semanticDist": json.Number("5"), "planSalt": json.Number("9")},
		map[string]any{"verbCodes": map[string]any{"v": 1}, "resourceCodes": map[string]any{"r": 2}})
	if err != nil || fmt.Sprint(got) != "[1 2 5 9]" {
		t.Fatalf("%v %v", got, err)
	}
}

func zkKillPolicy() map[string]any {
	w := map[string]any{}
	for _, k := range []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta"} {
		w[k] = 1
	}
	p := map[string]any{"weights": w, "policyVerb": "v", "policyResource": "r", "revMax": "reversible"}
	for _, k := range []string{"theta1", "theta2", "kappa", "budgetB", "policyParamBound", "expiresAt", "notBefore", "maxBlast", "maxDepth", "rateMax", "allocParent"} {
		p[k] = 1
	}
	return p
}

func TestZkQuantizePolicyStrictAndNames(t *testing.T) {
	opts := map[string]any{"verbCodes": map[string]any{"v": 7}, "resourceCodes": map[string]any{"r": 8}}
	got, err := QuantizePolicyStruct(zkKillPolicy(), opts)
	if err != nil || fmt.Sprint(got) != "[1 1 1 1 1 1 1 1 1 1 7 8 1 1 1 1 1 0 1 1]" {
		t.Fatalf("%v %v", got, err)
	}
	strict := map[string]any{"strictCatalog": true, "verbCodes": map[string]any{}, "resourceCodes": map[string]any{"r": 8}}
	if got, err := QuantizePolicyStruct(zkKillPolicy(), strict); err == nil {
		t.Errorf("a verb missing from the strict catalog quantized to %v", got)
	}
	bad := zkKillPolicy()
	bad["weights"].(map[string]any)["alpha"] = "x"
	if _, err := QuantizePolicyStruct(bad, opts); err == nil || err.Error() != "policyvm quantize: wAlpha is not a uint64" {
		t.Errorf("%v", err)
	}
}

func TestZkSignalAndPinReaders(t *testing.T) {
	if b, ok := zkSignalBig(zkUndefined); ok || b != nil {
		t.Error("undefined signal")
	}
	if b, ok := zkSignalBig("01"); ok || b != nil {
		t.Error("non-canonical signal")
	}
	if b, ok := zkSignalBig("12"); !ok || b.Int64() != 12 {
		t.Error("canonical signal")
	}
	if b, ok := zkPinBig(json.Number("9007199254740993")); ok || b != nil {
		t.Error("an unsafe integer pin")
	}
	if b, ok := zkPinBig(json.Number("5")); !ok || b.Int64() != 5 {
		t.Error("a safe integer pin")
	}
}

func TestZkCircuitsPathNeedsDirectory(t *testing.T) {
	t.Setenv("ATLAS_PCA_CIRCUITS_DIR", "")
	if p, err := zkCircuitsPath("circuits/build/x.wasm"); err == nil {
		t.Errorf("resolved %q without a directory", p)
	}
	t.Setenv("ATLAS_PCA_CIRCUITS_DIR", "/zk-dir")
	if p, err := zkCircuitsPath("circuits/build/x.wasm"); err != nil || p != filepath.Join("/zk-dir", "build", "x.wasm") {
		t.Errorf("%q %v", p, err)
	}
}

func TestZkCeremonyLabelNilCeremonyMap(t *testing.T) {
	_ = zkCeremonyLabel(map[string]any{"ceremony": map[string]any(nil)}, "pca-policyvm-v1")
}

func zkKillCanonEnvelope(sig []any, circuit string) map[string]any {
	pr := map[string]any{"pi_a": []any{"1", "2", "1"}, "pi_b": []any{[]any{"1", "2"}, []any{"3", "4"}, []any{"1", "0"}}, "pi_c": []any{"1", "2", "1"}, "protocol": "groth16", "curve": "bn128"}
	return map[string]any{"system": "groth16-bn254", "circuit": circuit, "proof": pr, "publicSignals": sig}
}

func TestZkComplianceBackendErrorsAreNotVerdicts(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-key.json")
	b := CreateGroth16SnarkBackend(map[string]any{"verificationKeyPath": missing})
	c1, c2, c3 := B64u(make([]byte, 32)), B64u([]byte("0123456789abcdef0123456789abcdef")), B64u([]byte("fedcba9876543210fedcba9876543210"))
	tag := func(c string) string { s, _ := CommitmentField(c); return s }
	sig := []any{"0", "0", "0", tag(c1), tag(c2), tag(c3), "1"}
	in := ZkSnarkInput{Proof: zkKillCanonEnvelope(sig, "pca-compliance-v1"), PolicyCommit: c1, PlanCommit: c2, ActionCommit: c3}
	if ok, err := b.VerifySnark(in); ok || err == nil {
		t.Errorf("unreadable key: %v %v", ok, err)
	}
	in.PolicyCommit = "!!"
	if ok, err := b.VerifySnark(in); ok || err == nil {
		t.Errorf("bad commitment: %v %v", ok, err)
	}
}

func TestZkBoundBackendLabelNeedsAllFourPins(t *testing.T) {
	pins := []string{"expectActionHash", "expectPolicyHash", "expectPlanHash", "expectRiskHash"}
	h := map[string]any{"hi": "1", "lo": "2"}
	for skip := -1; skip < len(pins); skip++ {
		o := map[string]any{}
		for i, k := range pins {
			if i != skip {
				o[k] = h
			}
		}
		l := CreatePolicyVmBoundSnarkBackend(o).(AssuranceLabeler).Assurance()
		if skip < 0 && l.Level != "policyvm_snark" || skip >= 0 && (l.Level != "unknown" || l.Vendor != "policyvm-unbound") {
			t.Errorf("skip %d: %+v", skip, l)
		}
	}
	for _, only := range pins {
		l := CreatePolicyVmBoundSnarkBackend(map[string]any{only: h}).(AssuranceLabeler).Assurance()
		if l.Level != "unknown" {
			t.Errorf("only %s: %+v", only, l)
		}
	}
}

func TestZkBoundBackendHalvesGate(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-key.json")
	pinned := func(slot int) map[string]any {
		o := map[string]any{"verificationKeyPath": missing}
		for k, at := range map[string]int{"expectActionHash": 0, "expectPolicyHash": 2, "expectPlanHash": 4, "expectRiskHash": 9} {
			o[k] = map[string]any{"hi": fmt.Sprintf("p%d", at), "lo": fmt.Sprintf("p%d", at+1)}
			if at == slot {
				o[k] = map[string]any{"hi": "other", "lo": fmt.Sprintf("p%d", at+1)}
			}
		}
		return o
	}
	in := ZkSnarkInput{Proof: map[string]any{"circuit": "pca-policyvm-v2", "publicSignals": zkKillSignals(17)}}
	if ok, err := CreatePolicyVmBoundSnarkBackend(pinned(-1)).VerifySnark(in); ok || err == nil {
		t.Errorf("all halves match, the key is read: %v %v", ok, err)
	}
	for _, slot := range []int{0, 2, 4, 9} {
		if ok, err := CreatePolicyVmBoundSnarkBackend(pinned(slot)).VerifySnark(in); ok || err != nil {
			t.Errorf("mismatch at %d: %v %v", slot, ok, err)
		}
	}
}

func TestZkProveStopsOnFaults(t *testing.T) {
	groth16Mu.Lock()
	prev := groth16Current
	groth16Mu.Unlock()
	defer func() {
		groth16Mu.Lock()
		groth16Current = prev
		groth16Mu.Unlock()
	}()
	boom := errors.New("prover boom")
	if err := SetGroth16Backend(&Groth16Backend{
		Verify: func(string, bool, []byte, []byte, []byte) (bool, string, error) { return true, "", nil },
		Prove:  func(string, []byte, []byte, []byte, []byte) ([]byte, error) { return nil, boom },
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wasm := filepath.Join(dir, "w.wasm")
	if err := os.WriteFile(wasm, []byte("wasm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := ProvePolicyVmCompliance(map[string]any{"a": 1}, map[string]any{"wasmPath": wasm, "zkeyPath": filepath.Join(dir, "missing.zkey")}); err == nil || out != nil {
		t.Errorf("missing zkey: %v %v", out, err)
	}
	zkey := filepath.Join(dir, "z.zkey")
	if err := os.WriteFile(zkey, []byte("zkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := ProvePolicyVmCompliance(map[string]any{"a": 1}, map[string]any{"wasmPath": wasm, "zkeyPath": zkey}); !errors.Is(err, boom) || out != nil {
		t.Errorf("prover fault: %v %v", out, err)
	}
}
