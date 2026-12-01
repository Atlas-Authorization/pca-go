//go:build less && cgo

package pca

import "testing"

func TestP3xLessSignAllocFailureIsAnError(t *testing.T) {
	_, sk, err := LessCat1Keygen(lessSeedOf(7, 1))
	if err != nil {
		t.Fatal(err)
	}
	lessSeamAllocator(1)
	defer lessSeamReset()
	sig, err := LessCat1Sign(sk, []byte("m"), lessSeedOf(3, 9))
	if err == nil || sig != nil || err.Error() != "lessCat1Sign: signing failed" {
		t.Fatalf("sign with a failing allocator: %v %v", sig, err)
	}
}

// The overflow bound is exact: one past it is refused before any allocation (errno stays 0), so the bound is not one too low.
func TestP3xLessSignOverflowBoundExact(t *testing.T) {
	_, sk, err := LessCat1Keygen(lessSeedOf(7, 1))
	if err != nil {
		t.Fatal(err)
	}
	seed := lessSeedOf(3, 9)
	msg := []byte("m")
	_, _, sigMax := lessCat1Sizes()
	sig := make([]byte, sigMax)
	var n uint64
	ok, cerr := lessCat1SignRaw(lessPtr(sk), uint64(len(sk)), lessPtr(msg), lessSignOverflowBound()+1, lessPtr(seed), 32, lessPtr(sig), sigMax, &n)
	if ok || cerr != nil {
		t.Fatalf("msg_len one past the bound: ok %v errno %v, want a refusal with errno 0", ok, cerr)
	}
}
