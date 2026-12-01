package pca

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	ed "filippo.io/edwards25519"
)

func TestP2xSignerPopChallengeNeverZero(t *testing.T) {
	old := frostPopH2S
	frostPopH2S = func([]byte) *ed.Scalar { return ed.NewScalar() }
	defer func() { frostPopH2S = old }()
	e := signerPopChallenge(bytes.Repeat([]byte{3}, 32), 1, bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32))
	if e == nil {
		t.Fatal("a zero challenge is replaced by the scalar one")
	}
	want := make([]byte, 32)
	want[0] = 1
	if !bytes.Equal(e.Bytes(), want) {
		t.Fatalf("got %x", e.Bytes())
	}
}

func TestP2xVerifyAllowTokenRefusesAWrongTyp(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	gk := bytes.Repeat([]byte{3}, 32)
	msg := []byte("m")
	body := map[string]any{"typ": "pca.frost.other", "action_digest": FrostActionDigest(msg), "group_pk": b64.EncodeToString(gk), "nonce": "n"}
	cb, err := CanonicalBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	tok := map[string]any{"body": body, "sig": b64.EncodeToString(ed25519.Sign(priv, cb))}
	ok, reason := VerifyAllowToken(tok, pub, gk, msg, 1)
	if ok || reason != "allow token wrong typ (pca.frost.other)" {
		t.Fatalf("got %v %q", ok, reason)
	}
	body["typ"] = AllowTokenTyp
	cb, err = CanonicalBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	tok["sig"] = b64.EncodeToString(ed25519.Sign(priv, cb))
	if ok, reason := VerifyAllowToken(tok, pub, gk, msg, 1); !ok || reason != "" {
		t.Fatalf("the right typ verifies: %v %q", ok, reason)
	}
}
