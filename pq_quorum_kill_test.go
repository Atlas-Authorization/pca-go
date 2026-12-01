package pca

import (
	"bytes"
	"testing"
)

// l4QSet builds a one-of-n set of pure ML-DSA-65 signers and the key pair behind each canonical index.
func l4QSet(t *testing.T, base byte, n, th int) (QuorumSet, map[int]*PqKeyPair) {
	t.Helper()
	kps := make([]*PqKeyPair, n)
	in := make([]QuorumSignerInput, n)
	for i := range kps {
		kp, err := GeneratePqKeyPairFromSeed("ML-DSA-65", bytes.Repeat([]byte{base + byte(i)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		in[i] = QuorumSignerInput{Alg: "ml-dsa-65", Keys: QuorumKeys{MlDsaPub: kp.Public}}
	}
	res := BuildQuorumSet(in, th, 0)
	if !res.OK {
		t.Fatalf("set refused: %s", res.Reason)
	}
	by := map[int]*PqKeyPair{}
	for i, e := range res.Set.Signers {
		for _, kp := range kps {
			if kp.Public == e.Pq {
				by[i] = kp
			}
		}
	}
	return res.Set, by
}

func l4QKeys(kp *PqKeyPair) SuiteKeys { return SuiteKeys{Opts: &SuiteOpts{Alg: "ml-dsa-65", Pq: kp}} }

func l4QProof(t *testing.T, set QuorumSet, by map[int]*PqKeyPair, epoch float64, digest string) QuorumProof {
	t.Helper()
	sh, err := SignQuorumShare(set, 0, epoch, digest, l4QKeys(by[0]))
	if err != nil {
		t.Fatal(err)
	}
	return AssembleQuorumProof(set, []any{sh})
}

func TestL4QuorumVerifiesAFloatEpochAndReportsNoDetail(t *testing.T) {
	set, by := l4QSet(t, 1, 1, 1)
	digest := QuorumActionDigest([]byte("act"))
	proof := l4QProof(t, set, by, 5, digest)
	v := VerifyQuorumValue(map[string]any{"set": set, "proof": proof, "epoch": float64(5), "actionDigest": digest})
	if !v.OK || v.Count != 1 || v.Detail != -1 {
		t.Fatalf("got %+v", v)
	}
	if r := VerifyQuorumValue("x"); r.OK || r.Reason != "malformed" || r.Detail != -1 {
		t.Fatalf("a refusal carries no detail: %+v", r)
	}
}

func TestL4QuorumRefusesAnActionThatCannotBeHashed(t *testing.T) {
	set, _ := l4QSet(t, 1, 1, 1)
	proof := map[string]any{"set_id": set.ID, "sigs": []any{}}
	v := VerifyQuorumValue(map[string]any{"set": set, "proof": proof, "epoch": float64(5), "actionDigest": "\xed\xa0\x80"})
	if v.OK || v.Reason != "malformed" {
		t.Fatalf("got %+v", v)
	}
}

func TestL4QuorumRequireHashBasedAtTheSafeIntegerLimit(t *testing.T) {
	set, by := l4QSet(t, 1, 1, 1)
	digest := QuorumActionDigest([]byte("act"))
	proof := l4QProof(t, set, by, 5, digest)
	v := VerifyQuorumValue(map[string]any{"set": set, "proof": proof, "epoch": float64(5), "actionDigest": digest, "requireHashBased": jsNumber(9007199254740991)})
	if v.OK || v.Reason != "diversity-unmet" {
		t.Fatalf("got %+v", v)
	}
}

func TestL4QuorumBuildRefusesAClassicalSignerWithAPqKey(t *testing.T) {
	ed := killFixKey("quorum-ed").Public
	signers := []any{map[string]any{"alg": "ed25519", "keys": map[string]any{"edPub": ed, "slhDsa256sPub": ""}}}
	if r := BuildQuorumSetValue(signers, jsNumber(1), jsNumber(0)); r.OK || r.Reason != "bad-set" {
		t.Fatalf("got %+v", r)
	}
}

// A wire set whose id was computed over a signer entry that does not parse is never accepted.
func TestL4QuorumLoadRefusesAnUnparseableEntry(t *testing.T) {
	set, _ := l4QSet(t, 1, 1, 1)
	valid := set.Signers[0]
	id, err := quorumSetID(2, 0, []QuorumSignerEntry{valid, {}})
	if err != nil {
		t.Fatal(err)
	}
	wire := map[string]any{"signers": []any{map[string]any{"alg": valid.Alg, "pq": valid.Pq}, map[string]any{"alg": "nope", "pq": "x"}},
		"id": id, "t": jsNumber(2), "minHashBased": jsNumber(0)}
	if r := LoadQuorumSet(wire); r.OK || r.Reason != "bad-set" {
		t.Fatalf("got %+v", r)
	}
}

func TestL4QuorumChainVerdictJSONWritesDecimalEpochs(t *testing.T) {
	set, _ := l4QSet(t, 1, 1, 1)
	j := ChainVerdict{OK: true, Set: set, Epoch: 10, Length: 10}.JSON()
	if j["epoch"] != jsonNumberOf(10) || j["length"] != jsonNumberOf(10) {
		t.Fatalf("got %v", j)
	}
}

func TestL4QuorumRotationChainAtADoubleDigitEpoch(t *testing.T) {
	s0, by0 := l4QSet(t, 1, 1, 1)
	s1, _ := l4QSet(t, 40, 1, 1)
	sh, err := SignRotationShare(s0, 0, 10, s1, l4QKeys(by0[0]))
	if err != nil {
		t.Fatal(err)
	}
	cert := BuildRotationCert(s0, 10, s1, []any{sh})
	v := VerifyRotationChain(s0, float64(10), []any{cert})
	if !v.OK || v.Epoch != 11 || v.Length != 1 || v.Set.ID != s1.ID {
		t.Fatalf("got %+v", v)
	}
}

func TestL4QuorumShareBytesOfAnUnknownSuite(t *testing.T) {
	n, err := quorumShareBytes("nope")
	if err == nil || n != 0 {
		t.Fatalf("got %d %v", n, err)
	}
}

func TestL4QuorumProofSizeClampsAndIgnoresOutOfRangeIndices(t *testing.T) {
	set := QuorumSet{T: -1, Signers: []QuorumSignerEntry{{Alg: "ml-dsa-65"}}}
	one, err := quorumShareBytes("ml-dsa-65")
	if err != nil {
		t.Fatal(err)
	}
	r, err := QuorumProofSize(set, []int{0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if r.MinBytes != 0 || r.MaxBytes != 0 || r.ChosenBytes == nil || *r.ChosenBytes != one {
		t.Fatalf("got %+v", r)
	}
}
