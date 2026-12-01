package pca

import "testing"

// frost_pq_cosign.go VerifyHybridFrostCosign: an unknown groupAlg is refused with its own reason.
func TestN1xFrostVerifyUnknownGroupAlg(t *testing.T) {
	w := frostPqKillMake(t)
	o := VerifyHybridFrostOptions{GuardianPqPublicKey: w.pq.Public}
	v := VerifyHybridFrostCosign(w.with("groupAlg", "bogus"), w.msg, w.gpk, w.signer, o)
	if v.OK || v.Reason != "unknown groupAlg 'bogus'" {
		t.Fatalf("%+v", v)
	}
}
