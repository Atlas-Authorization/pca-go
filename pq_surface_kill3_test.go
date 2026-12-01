package pca

import "testing"

func kill3PqBinding(kp *KeyPair, pq string, epoch float64, aud string) map[string]any {
	msg := pqBindDomain + kp.Public + "\x00" + pq + "\x00" + jsNumberString(epoch) + "\x00" + aud
	return map[string]any{"ed": kp.Public, "pq": pq, "epoch": epoch, "aud": aud, "sig": B64u(kp.Sign([]byte(msg)))}
}

func TestKill3PqSecretKeyRefusals(t *testing.T) {
	if s, err := MlDsa65Sign([]byte{1, 2}, []byte("m")); err == nil || s != nil || err.Error() != "mlDsa65Sign: malformed secret key" {
		t.Fatalf("%v %v", s, err)
	}
	if s, err := MlDsa87Sign([]byte{1, 2}, []byte("m")); err == nil || s != nil || err.Error() != "mlDsa87Sign: malformed secret key" {
		t.Fatalf("%v %v", s, err)
	}
}

func TestKill3PqWellFormedPublicKey(t *testing.T) {
	good := B64u(make([]byte, 1952))
	if !IsWellFormedPqPublicKey(good) {
		t.Fatal("a 1952-byte key was refused")
	}
	for name, v := range map[string]any{"number": 5.0, "nil": nil, "short": "AA", "not base64url": "!!", "padded": good + "="} {
		if IsWellFormedPqPublicKey(v) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestKill3PqPinForAcceptsAndRefuses(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKeyPair()
	pq := B64u(make([]byte, 1952))
	for _, ep := range []float64{1, 7, 9007199254740991} {
		pin := PqPinFor(kill3PqBinding(kp, pq, ep, "aud"), "aud")
		if len(pin) != 1 || pin[kp.Public] != pq {
			t.Fatalf("epoch %v: %v", ep, pin)
		}
	}
	for _, ep := range []float64{0, -1, 0.5, 9007199254740992} {
		if pin := PqPinFor(kill3PqBinding(kp, pq, ep, "aud"), "aud"); pin != nil {
			t.Errorf("epoch %v accepted", ep)
		}
	}
	for _, k := range []string{"ed", "sig", "pq", "aud", "epoch"} {
		b := kill3PqBinding(kp, pq, 1, "aud")
		delete(b, k)
		if PqPinFor(b, "aud") != nil {
			t.Errorf("binding without %s accepted", k)
		}
	}
	if PqPinFor(kill3PqBinding(kp, pq, 1, "aud"), "other") != nil {
		t.Error("another audience accepted")
	}
	if PqPinFor(kill3PqBinding(kp, pq, 1, ""), "") != nil {
		t.Error("an empty audience accepted")
	}
	if PqPinFor(kill3PqBinding(kp, "AA", 1, "aud"), "aud") != nil {
		t.Error("a malformed pq key accepted")
	}
	forged := kill3PqBinding(kp, pq, 1, "aud")
	forged["sig"] = kill3PqBinding(other, pq, 1, "aud")["sig"]
	if PqPinFor(forged, "aud") != nil {
		t.Error("a signature by another key accepted")
	}
}
