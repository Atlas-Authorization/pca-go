//go:build less && cgo

package pca

import "testing"

func TestLessWrapperKillGoSideErrors(t *testing.T) {
	_, sk, err := LessCat1Keygen(lessSeedOf(7, 1))
	if err != nil {
		t.Fatal(err)
	}
	if pk, s, err := LessCat1Keygen(make([]byte, 31)); err == nil || pk != nil || s != nil || err.Error() != "lessCat1Keygen: seed must be 32 bytes" {
		t.Fatalf("short keygen seed: %v %v %v", pk, s, err)
	}
	if sig, err := LessCat1Sign(sk, []byte("m"), make([]byte, 31)); err == nil || sig != nil || err.Error() != "lessCat1Sign: seed must be 32 bytes" {
		t.Fatalf("short sign seed: %v %v", sig, err)
	}
	for _, bad := range [][]byte{sk[:31], append(append([]byte{}, sk...), 0)} {
		if sig, err := LessCat1Sign(bad, []byte("m"), lessSeedOf(3, 9)); err == nil || sig != nil || err.Error() != "lessCat1Sign: secret key must be 32 bytes" {
			t.Fatalf("sk len %d: %v %v", len(bad), sig, err)
		}
	}
}
