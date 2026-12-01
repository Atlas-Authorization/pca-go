package pca

import (
	"bytes"
	"strings"
	"testing"
)

type p8xSignerWorld struct {
	ks      *FrostKeyShares
	svcs    []*GuardianSignerService
	token   any
	message []byte
	store   *MemoryFrostNonceStore
}

func p8xSignerMake(t *testing.T) p8xSignerWorld {
	t.Helper()
	ks, err := FrostTrustedDealerKeygen(2, 2, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{6}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	authority, ok := DecodeB64uStrict(kp.Public, 32)
	if !ok {
		t.Fatal("authority key")
	}
	store := NewMemoryFrostNonceStore()
	w := p8xSignerWorld{ks: ks, message: []byte("p8x signer message"), store: store}
	for i, p := range ks.ParticipantShares {
		o := GuardianSignerOptions{Identifier: p.Identifier, Share: p.Share, GroupPublicKey: ks.GroupPublicKey, Threshold: 2, PolicyAuthorityPublicKey: authority}
		if i == 0 {
			o.NonceStore = store
		}
		s, err := NewGuardianSignerService(o)
		if err != nil {
			t.Fatal(err)
		}
		w.svcs = append(w.svcs, s)
	}
	w.token, err = IssueAllowToken(seed, IssueAllowOptions{Message: w.message, GroupPublicKey: ks.GroupPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A session resumed from the durable store is kept in memory, so a refused round 2 does not lose it.
func TestP8xRound2ResumedSessionStaysLive(t *testing.T) {
	w := p8xSignerMake(t)
	if r := w.svcs[0].Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "p8x-resume"}); r["ok"] != true {
		t.Fatalf("round1: %v", r)
	}
	p := w.ks.ParticipantShares[0]
	restarted, err := NewGuardianSignerService(GuardianSignerOptions{Identifier: p.Identifier, Share: p.Share, GroupPublicKey: w.ks.GroupPublicKey, Threshold: 2,
		PolicyAuthorityPublicKey: bytes.Repeat([]byte{8}, 32), NonceStore: w.store})
	if err != nil {
		t.Fatal(err)
	}
	r := restarted.Round2(map[string]any{"typ": "pca.frost.round2.v1", "session_id": "p8x-resume", "message": "!"})
	if r["ok"] != false || r["reason"] != "message not canonical base64url" {
		t.Fatalf("round2: %v", r)
	}
	if restarted.sessions["p8x-resume"] == nil {
		t.Fatal("the session recovered from the store must stay in memory")
	}
}

// With our commitment listed twice, the first listing is the one that is compared with round 1.
func TestP8xRound2UsesTheFirstListingOfOurCommitment(t *testing.T) {
	w := p8xSignerMake(t)
	var commitments, vshares []any
	for i, s := range w.svcs {
		r := s.Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "p8x-dup"})
		if r["ok"] != true {
			t.Fatalf("round1: %v", r)
		}
		commitments = append(commitments, r["commitment"])
		vshares = append(vshares, map[string]any{"identifier": jsNumber(float64(w.ks.ParticipantShares[i].Identifier)), "publicKey": b64.EncodeToString(w.ks.ParticipantShares[i].PublicKey)})
	}
	own := commitments[0].(map[string]any)
	other := commitments[1].(map[string]any)
	dup := map[string]any{"identifier": own["identifier"], "hiding": other["hiding"], "binding": other["binding"]}
	req := map[string]any{"typ": "pca.frost.round2.v1", "session_id": "p8x-dup", "message": b64.EncodeToString(w.message), "group_pk": b64.EncodeToString(w.ks.GroupPublicKey),
		"allow": w.token, "commitments": []any{own, dup}, "verification_shares": vshares}
	r := w.svcs[0].Round2(req)
	reason, _ := r["reason"].(string)
	if strings.Contains(reason, "equivocation") {
		t.Fatalf("the first listing matches round 1: %v", r)
	}
}
