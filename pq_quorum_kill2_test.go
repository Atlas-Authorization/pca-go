package pca

import "testing"

func TestN3yQuorumExpectedSetIDIsEnforced(t *testing.T) {
	set, by := l4QSet(t, 1, 1, 1)
	digest := QuorumActionDigest([]byte("act"))
	proof := l4QProof(t, set, by, 5, digest)
	in := VerifyQuorumInput{Set: set, Proof: proof, Epoch: float64(5), ActionDigest: digest}
	if v := VerifyQuorum(in); !v.OK {
		t.Fatalf("no pin: %+v", v)
	}
	in.ExpectedSetID = "not-the-set"
	if v := VerifyQuorum(in); v.OK || v.Reason != "set-mismatch" {
		t.Fatalf("a wrong pinned id: %+v", v)
	}
	in.ExpectedSetID = set.ID
	if v := VerifyQuorum(in); !v.OK {
		t.Fatalf("the right pinned id: %+v", v)
	}
}

func TestN3yRotationDigestRefusesAnUncanonicalId(t *testing.T) {
	d, err := RotationActionDigest("\xed\xa0\x80", 1)
	if err == nil || d != "" {
		t.Fatalf("got %q %v", d, err)
	}
}

func TestN3yRotationChainOkVerdictHasNoFailingLink(t *testing.T) {
	s0, by0 := l4QSet(t, 1, 1, 1)
	s1, _ := l4QSet(t, 40, 1, 1)
	sh, err := SignRotationShare(s0, 0, 0, s1, l4QKeys(by0[0]))
	if err != nil {
		t.Fatal(err)
	}
	v := VerifyRotationChain(s0, float64(0), []any{BuildRotationCert(s0, 0, s1, []any{sh})})
	if !v.OK || v.At != -1 {
		t.Fatalf("got %+v", v)
	}
}
