package pca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestK3xZkReversibilityIndexUnknownClassReturnsZero(t *testing.T) {
	v, err := zkReversibilityIndex("bogus", "action")
	if err == nil || v != 0 || err.Error() != `policyvm quantize: unknown action class "bogus"` {
		t.Fatalf("%d %v", v, err)
	}
}

// A prover answer that is not JSON is reported as the parse failure, not as a missing proof.
func TestK3xZkProveRefusesAnUnparsableProverAnswer(t *testing.T) {
	groth16Mu.Lock()
	prev := groth16Current
	groth16Mu.Unlock()
	defer func() {
		groth16Mu.Lock()
		groth16Current = prev
		groth16Mu.Unlock()
	}()
	if err := SetGroth16Backend(&Groth16Backend{
		Verify: func(string, bool, []byte, []byte, []byte) (bool, string, error) { return true, "", nil },
		Prove:  func(string, []byte, []byte, []byte, []byte) ([]byte, error) { return []byte("{"), nil },
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wasm, zkey := filepath.Join(dir, "w.wasm"), filepath.Join(dir, "z.zkey")
	for _, p := range []string{wasm, zkey} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := ProvePolicyVmCompliance(map[string]any{"a": 1}, map[string]any{"wasmPath": wasm, "zkeyPath": zkey})
	if err == nil || out != nil || err.Error() == "zk: the prover returned no proof" {
		t.Fatalf("%v %v", out, err)
	}
}
