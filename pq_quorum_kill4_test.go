package pca

import (
	"encoding/json"
	"testing"
)

func TestP2xQuorumNumberKeepsGoIntegers(t *testing.T) {
	if got := quorumNumber(5); got != jsNumber(5) {
		t.Fatalf("int: %v", got)
	}
	if got := quorumNumber(int64(7)); got != jsNumber(7) {
		t.Fatalf("int64: %v", got)
	}
	if got := quorumNumber(2.5); got != jsNumber(2.5) {
		t.Fatalf("float64: %v", got)
	}
	if got := quorumNumber("x"); got != "x" {
		t.Fatalf("other: %v", got)
	}
}

func TestP2xQuorumPqKeyMemberNames(t *testing.T) {
	for p, want := range map[pqPrim]string{pqMlDsa65: "mlDsaPub", pqMlDsa87: "mlDsa87Pub", pqSlh128f: "slhDsaPub",
		pqFnDsa512: "fnDsa512Pub", pqFnDsa1024: "fnDsa1024Pub", pqSlh256s: "slhDsa256sPub"} {
		if got := quorumPqKeyMember(p); got != want {
			t.Errorf("%v: %q, want %q", p, got, want)
		}
	}
}

func TestP2xQuorumSetIDRefusesAnUncanonicalEntry(t *testing.T) {
	id, err := quorumSetID(1, 0, []QuorumSignerEntry{{Alg: "\xed\xa0\x80", Pq: "x"}})
	if err == nil || id != "" {
		t.Fatalf("%q %v", id, err)
	}
}

func TestP2xVerifyQuorumTypedAppliesRequireHashBased(t *testing.T) {
	set, by := l4QSet(t, 1, 1, 1)
	digest := QuorumActionDigest([]byte("act"))
	proof := l4QProof(t, set, by, 5, digest)
	in := VerifyQuorumInput{Set: set, Proof: proof, Epoch: float64(5), ActionDigest: digest}
	if v := VerifyQuorum(in); !v.OK {
		t.Fatalf("control: %+v", v)
	}
	in.RequireHashBased = jsNumber(9007199254740991)
	if v := VerifyQuorum(in); v.OK || v.Reason != "diversity-unmet" {
		t.Fatalf("%+v", v)
	}
}

func TestP2xRotationDigestOmitsAnAbsentEpoch(t *testing.T) {
	got, err := rotationDigestValue("id", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonBytes(map[string]any{"kind": quorumRotateKind, "to_set_id": "id"})
	if err != nil {
		t.Fatal(err)
	}
	if want := B64u(sha384Sum(b)); got != want {
		t.Fatalf("%q != %q", got, want)
	}
}

func TestP2xSignRotationShareRefusesAnUncanonicalToSet(t *testing.T) {
	s0, by0 := l4QSet(t, 1, 1, 1)
	sh, err := SignRotationShare(s0, 0, 0, QuorumSet{ID: "\xed\xa0\x80"}, l4QKeys(by0[0]))
	if err == nil {
		t.Fatalf("%+v %v", sh, err)
	}
}

func TestP2xIsRotationForkAbsentIsNotNull(t *testing.T) {
	a := map[string]any{"to_set": map[string]any{"id": "a"}, "from_epoch": json.Number("1")}
	b := map[string]any{"to_set": map[string]any{"id": "b"}, "from_epoch": json.Number("1")}
	if !IsRotationFork(a, b) {
		t.Fatal("two absent from_set_id members are equal")
	}
	b["from_set_id"] = nil
	if IsRotationFork(a, b) {
		t.Fatal("an absent member is not equal to a null one")
	}
}

func TestP2xQuorumProofSizeClampsAThresholdAboveTheSigners(t *testing.T) {
	set := QuorumSet{T: 5, Signers: []QuorumSignerEntry{{Alg: "ml-dsa-65"}}}
	one, err := quorumShareBytes("ml-dsa-65")
	if err != nil {
		t.Fatal(err)
	}
	r, err := QuorumProofSize(set, nil)
	if err != nil || r.MinBytes != one || r.MaxBytes != one || r.T != 5 {
		t.Fatalf("%+v %v", r, err)
	}
}
