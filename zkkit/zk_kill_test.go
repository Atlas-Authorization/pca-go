package zkkit

import (
	"encoding/json"
	"strings"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

func l2dValidInputs(t *testing.T) (vk, proof, signals []byte) {
	t.Helper()
	for _, c := range corpus(t) {
		if c.Name != "verifyPolicyVmProof/bn/valid" {
			continue
		}
		env, key := obj(parse(t, c.Args[0])), obj(obj(parse(t, c.Args[1]))["verificationKey"])
		vk, _ = json.Marshal(key)
		proof, _ = json.Marshal(env["proof"])
		signals, _ = json.Marshal(env["publicSignals"])
		return vk, proof, signals
	}
	t.Fatal("the corpus has no valid BN254 case")
	return nil, nil, nil
}

func TestL2dVerifyUnknownCurveIsAnErrorWithNoVerdict(t *testing.T) {
	ok, reason, err := Verify("p-256", false, []byte("{}"), []byte("{}"), []byte("[]"))
	if ok || reason != "" || err == nil || err.Error() != `zkkit: unknown curve "p-256"` {
		t.Fatalf("got %v %q %v", ok, reason, err)
	}
}

func TestL2dVerifyRequiresEveryInput(t *testing.T) {
	one, none := []byte("{"), []byte(nil)
	for i, in := range [][3][]byte{{none, one, one}, {one, none, one}, {one, one, none}} {
		ok, reason, err := Verify(pca.Groth16CurveBn254, false, in[0], in[1], in[2])
		if ok || reason != "" || err == nil ||
			err.Error() != "zkkit: the verification key, the proof and the public signals are required" {
			t.Fatalf("case %d: %v %q %v", i, ok, reason, err)
		}
	}
	// one byte is present: the library, not the argument check, judges it
	if ok, reason, err := Verify(pca.Groth16CurveBn254, false, one, one, one); ok || reason == "" || err != nil {
		t.Fatalf("one-byte inputs: %v %q %v", ok, reason, err)
	}
}

func TestL2dVerifyValidHasNoReasonAndStrictFaultHasNone(t *testing.T) {
	vk, proof, signals := l2dValidInputs(t)
	if ok, reason, err := Verify(pca.Groth16CurveBn254, false, vk, proof, signals); !ok || reason != "" || err != nil {
		t.Fatalf("valid: %v %q %v", ok, reason, err)
	}
	ok, reason, err := Verify(pca.Groth16CurveFromKey, true, vk, proof, signals)
	if ok || reason != "" || err == nil || !strings.HasPrefix(err.Error(), "zkkit: verify failed (") {
		t.Fatalf("library fault: %v %q %v", ok, reason, err)
	}
}

func TestL2dProveRefusals(t *testing.T) {
	if out, err := Prove("p-256", []byte{0}, []byte{0}, []byte("{}"), nil); out != nil || err == nil || err.Error() != `zkkit: unknown curve "p-256"` {
		t.Fatalf("curve: %v %v", out, err)
	}
	const req = "zkkit: the witness wasm, the zkey and the input are required"
	one, none := []byte{'{'}, []byte(nil)
	for i, in := range [][3][]byte{{none, one, one}, {one, none, one}, {one, one, none}} {
		if out, err := Prove(pca.Groth16CurveBn254, in[0], in[1], in[2], nil); out != nil || err == nil || err.Error() != req {
			t.Fatalf("case %d: %v %v", i, out, err)
		}
	}
	// one byte is present: the library judges it
	if _, err := Prove(pca.Groth16CurveBn254, one, one, one, nil); err == nil || !strings.HasPrefix(err.Error(), "zkkit: prove failed (") {
		t.Fatalf("one-byte inputs: %v", err)
	}
}

func TestL2dProveSeedLength(t *testing.T) {
	const bad = "zkkit: the seed must be 32 bytes"
	for _, n := range []int{0, 31, 33} {
		if _, err := Prove(pca.Groth16CurveBn254, []byte{0}, []byte{0}, []byte("{}"), make([]byte, n)); err == nil || err.Error() != bad {
			t.Fatalf("%d-byte seed: %v", n, err)
		}
	}
	for _, seed := range [][]byte{nil, make([]byte, SeedBytes)} {
		if _, err := Prove(pca.Groth16CurveBn254, []byte{0}, []byte{0}, []byte("{}"), seed); err == nil || err.Error() == bad {
			t.Fatalf("an acceptable seed reaches the library: %v", err)
		}
	}
}
