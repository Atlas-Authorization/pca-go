package pca

import "testing"

// Each of the three inputs that cannot be marshalled is refused before the backend is asked for a verdict.
func TestKill2Groth16VerifyRefusesUnmarshalableInputs(t *testing.T) {
	prev := GetGroth16Backend()
	defer func() {
		groth16Mu.Lock()
		groth16Current = prev
		groth16Mu.Unlock()
	}()
	calls := 0
	if err := SetGroth16Backend(&Groth16Backend{Verify: func(string, bool, []byte, []byte, []byte) (bool, string, error) {
		calls++
		return true, "", nil
	}}); err != nil {
		t.Fatal(err)
	}
	bad := make(chan int)
	good := map[string]any{}
	for name, args := range map[string][3]any{
		"verification key": {bad, good, []any{}},
		"proof":            {good, bad, []any{}},
		"public signals":   {good, good, bad},
	} {
		ok, _, err := Groth16Verify(Groth16CurveBn254, args[0], args[1], args[2], false)
		if ok || err == nil {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
	if calls != 0 {
		t.Fatalf("the backend was asked %d times", calls)
	}
}
