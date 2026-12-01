package pca

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func p4xHalves(at int) map[string]any {
	return map[string]any{"hi": fmt.Sprintf("p%d", at), "lo": fmt.Sprintf("p%d", at+1)}
}

func TestP4xPolicyVmBackendLabelNeedsAllThreePins(t *testing.T) {
	pins := []string{"expectActionHash", "expectPolicyHash", "expectPlanHash"}
	all := map[string]any{}
	for i, k := range pins {
		all[k] = p4xHalves(2 * i)
	}
	if l := CreatePolicyVmSnarkBackend(all).(AssuranceLabeler).Assurance(); l.Level != "policyvm_snark" {
		t.Errorf("all pinned: %+v", l)
	}
	for _, only := range pins {
		l := CreatePolicyVmSnarkBackend(map[string]any{only: p4xHalves(0)}).(AssuranceLabeler).Assurance()
		if l.Level != "unknown" || l.Vendor != "policyvm-unbound" {
			t.Errorf("only %s: %+v", only, l)
		}
	}
}

func TestP4xPolicyVmBackendGates(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-key.json")
	o := map[string]any{"verificationKeyPath": missing, "expectActionHash": p4xHalves(0), "expectPolicyHash": p4xHalves(2), "expectPlanHash": p4xHalves(4)}
	b := CreatePolicyVmSnarkBackend(o)
	// a proof of this circuit whose halves match reaches the key, whose read error is reported as is
	good := ZkSnarkInput{Proof: map[string]any{"circuit": "pca-policyvm-v1", "publicSignals": zkKillSignals(15)}}
	if ok, err := b.VerifySnark(good); ok || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key read: %v %v", ok, err)
	}
	// another circuit is a plain refusal
	other := ZkSnarkInput{Proof: map[string]any{"circuit": "pca-policyvm-v2", "publicSignals": zkKillSignals(15)}}
	if ok, err := b.VerifySnark(other); ok || err != nil {
		t.Errorf("other circuit: %v %v", ok, err)
	}
	// without a signal list there is nothing to compare, so the check is left to the verifier behind the key
	bare := ZkSnarkInput{Proof: map[string]any{"circuit": "pca-policyvm-v1"}}
	if ok, err := b.VerifySnark(bare); ok || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no signals: %v %v", ok, err)
	}
}

func TestP4xBoundBackendCircuitAndSignalGates(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-key.json")
	b := CreatePolicyVmBoundSnarkBackend(map[string]any{"verificationKeyPath": missing})
	for name, proof := range map[string]map[string]any{
		"other circuit": {"circuit": "pca-policyvm-v1", "publicSignals": zkKillSignals(17)},
		"no signals":    {"circuit": "pca-policyvm-v2"},
	} {
		if ok, err := b.VerifySnark(ZkSnarkInput{Proof: proof}); ok || err != nil {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	// the key read error is reported as is
	pins := map[string]any{"verificationKeyPath": missing, "expectActionHash": p4xHalves(0), "expectPolicyHash": p4xHalves(2),
		"expectPlanHash": p4xHalves(4), "expectRiskHash": p4xHalves(9)}
	in := ZkSnarkInput{Proof: map[string]any{"circuit": "pca-policyvm-v2", "publicSignals": zkKillSignals(17)}}
	if ok, err := CreatePolicyVmBoundSnarkBackend(pins).VerifySnark(in); ok || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key read: %v %v", ok, err)
	}
}

func TestP4xQuantizePolicyStructRefusesNullOptions(t *testing.T) {
	if v, err := QuantizePolicyStruct(map[string]any{}, nil); err == nil || v != nil || err.Error() != "policyvm quantize: the options are null" {
		t.Errorf("%v %v", v, err)
	}
}

func TestP4xPolicyVmContextMatchesNeedsSignals(t *testing.T) {
	ok, err := PolicyVmContextMatches(nil, false)
	if ok || err == nil || !strings.Contains(err.Error(), "the public signals are required") {
		t.Errorf("%v %v", ok, err)
	}
}

func TestP4xZkCircuitsPathAndKeyErrors(t *testing.T) {
	t.Setenv("ATLAS_PCA_CIRCUITS_DIR", "")
	if p, err := zkCircuitsPath("circuits/build/x.wasm"); err == nil || p != "" {
		t.Errorf("%q %v", p, err)
	}
	if k, err := zkKeyOf(map[string]any{"verificationKeyPath": 5}, nil, "circuits/build/x.json"); err == nil || k != nil || !strings.Contains(err.Error(), "verificationKeyPath must be a string") {
		t.Errorf("%v %v", k, err)
	}
}

func TestP4xZkProveReportsAMissingArtifact(t *testing.T) {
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
	wasm, zkey := filepath.Join(dir, "w.wasm"), filepath.Join(dir, "z.zkey")
	if err := os.WriteFile(zkey, []byte("zkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	// a missing witness program stops before the prover
	if _, err := ProvePolicyVmCompliance(map[string]any{"a": 1}, map[string]any{"wasmPath": wasm, "zkeyPath": zkey}); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, boom) {
		t.Errorf("missing wasm: %v", err)
	}
	if err := os.WriteFile(wasm, []byte("wasm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(zkey); err != nil {
		t.Fatal(err)
	}
	if _, err := ProvePolicyVmCompliance(map[string]any{"a": 1}, map[string]any{"wasmPath": wasm, "zkeyPath": zkey}); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, boom) {
		t.Errorf("missing zkey: %v", err)
	}
}
