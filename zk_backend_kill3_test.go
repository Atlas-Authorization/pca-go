package pca

import "testing"

func TestM2xGroth16VerifyRefusesAnUnmarshalableKey(t *testing.T) {
	prev := GetGroth16Backend()
	defer func() {
		groth16Mu.Lock()
		groth16Current = prev
		groth16Mu.Unlock()
	}()
	called := false
	if err := SetGroth16Backend(&Groth16Backend{Verify: func(string, bool, []byte, []byte, []byte) (bool, string, error) {
		called = true
		return true, "", nil
	}}); err != nil {
		t.Fatal(err)
	}
	ok, _, err := Groth16Verify(Groth16CurveBn254, make(chan int), map[string]any{}, []any{}, false)
	if ok || err == nil || called {
		t.Fatalf("an unmarshalable verification key must be an error before the backend: ok=%v err=%v called=%v", ok, err, called)
	}
}
