package pca

import (
	"bytes"
	"testing"
)

// A completed round 2 drops the secret round-1 nonces of the session and burns it.
func TestN2yRound2SuccessDropsSessionNonces(t *testing.T) {
	ks, err := FrostTrustedDealerKeygen(2, 2, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{5}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	authority, ok := DecodeB64uStrict(kp.Public, 32)
	if !ok {
		t.Fatal("authority key")
	}
	var svcs []*GuardianSignerService
	for _, p := range ks.ParticipantShares {
		s, err := NewGuardianSignerService(GuardianSignerOptions{Identifier: p.Identifier, Share: p.Share, GroupPublicKey: ks.GroupPublicKey, Threshold: 2, PolicyAuthorityPublicKey: authority})
		if err != nil {
			t.Fatal(err)
		}
		svcs = append(svcs, s)
	}
	message := []byte("n2y message")
	token, err := IssueAllowToken(seed, IssueAllowOptions{Message: message, GroupPublicKey: ks.GroupPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	var commitments, vshares []any
	for i, s := range svcs {
		r := s.Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "n2y-sid"})
		if r["ok"] != true {
			t.Fatalf("round1: %v", r)
		}
		commitments = append(commitments, r["commitment"])
		vshares = append(vshares, map[string]any{"identifier": jsNumber(float64(ks.ParticipantShares[i].Identifier)), "publicKey": b64.EncodeToString(ks.ParticipantShares[i].PublicKey)})
	}
	req := map[string]any{"typ": "pca.frost.round2.v1", "session_id": "n2y-sid", "message": b64.EncodeToString(message), "group_pk": b64.EncodeToString(ks.GroupPublicKey),
		"allow": token, "commitments": commitments, "verification_shares": vshares}
	r := svcs[0].Round2(req)
	if r["ok"] != true {
		t.Fatalf("round2: %v", r)
	}
	if len(svcs[0].sessions) != 0 {
		t.Fatalf("secret round-1 state kept after a signed session: %d", len(svcs[0].sessions))
	}
	if !svcs[0].spent["n2y-sid"] {
		t.Fatal("session not burned")
	}
}
