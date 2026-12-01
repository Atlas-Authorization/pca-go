package pca

import (
	"bytes"
	"testing"
)

func TestN1uConnSealOpenKeyAndLengthChecks(t *testing.T) {
	key := bytes.Repeat([]byte{4}, 32)
	aad := []byte("aad")
	sealed, err := connSeal(key, aad, []byte("hello"))
	if err != nil || len(sealed) != 12+5+16 {
		t.Fatalf("seal: %d %v", len(sealed), err)
	}
	if got, err := connOpen(key, aad, sealed); err != nil || string(got) != "hello" {
		t.Fatalf("open: %q %v", got, err)
	}
	empty, err := connSeal(key, aad, nil)
	if err != nil || len(empty) != 28 {
		t.Fatalf("empty seal: %d %v", len(empty), err)
	}
	if got, err := connOpen(key, aad, empty); err != nil || len(got) != 0 {
		t.Fatalf("a 28-byte record is a valid empty plaintext: %q %v", got, err)
	}
	if got, err := connOpen(key, aad, make([]byte, 27)); got != nil || err == nil || err.Error() != "short ciphertext" {
		t.Errorf("27 bytes: %q %v", got, err)
	}
	if got, err := connOpen(key, aad, make([]byte, 20)); got != nil || err == nil || err.Error() != "short ciphertext" {
		t.Errorf("20 bytes: %q %v", got, err)
	}
	if got, err := connSeal([]byte{1, 2, 3}, aad, []byte("x")); got != nil || err == nil {
		t.Errorf("a 3-byte key must not seal: %v %v", got, err)
	}
	if got, err := connOpen([]byte{1, 2, 3}, aad, make([]byte, 40)); got != nil || err == nil {
		t.Errorf("a 3-byte key must not open: %v %v", got, err)
	}
}

func TestN1uConnLocalKeyWrapperConstructionRefusals(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	if w, err := NewLocalKeyWrapper(map[string][]byte{"": key}, ""); w != nil || err == nil || err.Error() != "LocalKeyWrapper: key id must not be empty" {
		t.Errorf("empty id: %v %v", w, err)
	}
	if w, err := NewLocalKeyWrapper(map[string][]byte{"k": {1}}, "k"); w != nil || err == nil || err.Error() != "LocalKeyWrapper: keys must be 32 bytes" {
		t.Errorf("short key: %v %v", w, err)
	}
	if w, err := NewLocalKeyWrapper(map[string][]byte{"k": key}, "other"); w != nil || err == nil || err.Error() != "LocalKeyWrapper: the active key id is not in the key ring" {
		t.Errorf("missing active: %v %v", w, err)
	}
}

func TestN1uConnLocalKeyWrapperRingOperations(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{6}, 32), bytes.Repeat([]byte{7}, 32)
	w, err := NewLocalKeyWrapper(map[string][]byte{"k1": k1}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddKey("", k2); err == nil || err.Error() != "LocalKeyWrapper: key id must not be empty" {
		t.Errorf("empty id: %v", err)
	}
	if err := w.AddKey("k2", k2); err != nil {
		t.Fatal(err)
	}
	if err := w.SetActive("nope"); err == nil || err.Error() != "LocalKeyWrapper: the active key id is not in the key ring" {
		t.Errorf("SetActive unknown: %v", err)
	}
	if err := w.SetActive("k2"); err != nil {
		t.Fatal(err)
	}
	id, wrapped, err := w.Wrap([]byte("dek"), []byte("aad"))
	if err != nil || id != "k2" {
		t.Fatalf("the active key wraps: %q %v", id, err)
	}
	if err := w.RemoveKey("k2"); err == nil || err.Error() != "LocalKeyWrapper: cannot remove the active key" {
		t.Errorf("removing the active key: %v", err)
	}
	if err := w.RemoveKey("k1"); err != nil {
		t.Errorf("removing a ring key: %v", err)
	}
	if got, err := w.Unwrap("k1", wrapped, []byte("aad")); got != nil || err == nil || err.Error() != "unknown key id" {
		t.Errorf("a removed key unwraps nothing: %q %v", got, err)
	}
	if got, err := w.Unwrap("k2", wrapped, []byte("aad")); err != nil || string(got) != "dek" {
		t.Errorf("the active key still unwraps: %q %v", got, err)
	}
	w.Destroy()
	if _, _, err := w.Wrap([]byte("dek"), []byte("aad")); err == nil {
		t.Error("a destroyed ring cannot wrap")
	}
}

func TestN1uConnDecryptFieldBadKeyID(t *testing.T) {
	w, err := NewLocalKeyWrapper(map[string][]byte{"k": bytes.Repeat([]byte{8}, 32)}, "k")
	if err != nil {
		t.Fatal(err)
	}
	k := ConnectionKey{AgentID: "a", Provider: "p", ConnectionID: "c"}
	for name, id := range map[string]string{"not utf-8": "_w", "not b64u": "!"} {
		if got, err := connDecryptField(w, k, "accessToken", "pca1."+id+".AAAA.AAAA"); got != "" || err == nil || err.Error() != "bad key id" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}
