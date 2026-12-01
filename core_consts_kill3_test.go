package pca

import "testing"

func TestM5xCoreConstsWireValues(t *testing.T) {
	if PcactnWireVersion != 2 || PcactnVersion != 2 {
		t.Fatalf("wire version %d / %d", PcactnWireVersion, PcactnVersion)
	}
	if MaxRegexSourceCharsPerDocument != 8192 {
		t.Fatalf("MaxRegexSourceCharsPerDocument = %d", MaxRegexSourceCharsPerDocument)
	}
	if ReplayMinRetentionMs != 3_720_000 {
		t.Fatalf("ReplayMinRetentionMs = %d", ReplayMinRetentionMs)
	}
}

func TestM5xPqBindingError(t *testing.T) {
	const pk = "PQKEY"
	good := holderPqCommitment(pk)
	other := holderPqCommitment("OTHER")
	label := "hop 1"
	wantUnbound := label + ": suite 'ml-dsa-65' needs a PQ key bound to the signer, but the signer's holder carries no holder_pq commitment (unbound PQ keys are rejected; F-2)"
	wantMismatch := label + ": pq_pk does not match the signer's committed holder_pq (F-2)"
	if got := PqBindingError("ml-dsa-65", true, pk, nil, label); got != wantUnbound {
		t.Fatalf("no commitment: %q", got)
	}
	if got := PqBindingError("ml-dsa-65", true, pk, &good, label); got != "" {
		t.Fatalf("matching commitment: %q", got)
	}
	if got := PqBindingError("ml-dsa-65", true, pk, &other, label); got != wantMismatch {
		t.Fatalf("other commitment: %q", got)
	}
	if got := PqBindingError("ml-dsa-65", true, 7.0, &good, label); got != wantMismatch {
		t.Fatalf("non-string key: %q", got)
	}
	if got := PqBindingError("ed25519", true, 7.0, nil, label); got != "" {
		t.Fatalf("a suite without a PQ key needs no binding: %q", got)
	}
}
