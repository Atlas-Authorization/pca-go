package pca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A state file path that is a directory cannot be replaced: Save reports it.
func TestP6xMeshFileStoreRenameFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	err := NewFileMeshWitnessStore(target).Save(map[string]any{"seen": []any{}})
	if err == nil || !strings.Contains(err.Error(), "could not write the state file") {
		t.Fatalf("got %v", err)
	}
}

// A witness refuses to start over a stored state that does not import.
func TestP6xMeshWitnessRefusesBadStoredState(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	store := &MemoryMeshWitnessStore{}
	if err := store.Save(map[string]any{"seen": "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMeshWitness(kp, MeshWitnessOptions{Store: store}); err == nil {
		t.Fatal("a stored state with a malformed seen list must be refused")
	}
}

// A remembered head whose revocation list is not a list of strings is refused.
func TestP6xMeshImportStateRevIDsNotList(t *testing.T) {
	w, dk := lane1MeshWitness(t)
	if _, err := w.Cosign(lane1MeshReq(t, dk, nil, 1)); err != nil {
		t.Fatal(err)
	}
	state := w.ExportState()
	seen, _ := state["seen"].([]any)
	if len(seen) != 1 {
		t.Fatalf("state: %v", state)
	}
	rec, _ := seen[0].(map[string]any)
	rec["rev_ids"] = "x"
	err := w.ImportState(state)
	if err == nil || err.Error() != "witness: malformed state" {
		t.Fatalf("got %v", err)
	}
	if len(w.ExportState()["seen"].([]any)) != 1 {
		t.Fatal("a refused import changes nothing")
	}
}

// Asking for more cosignatures than there are witnesses fails with the plain message.
func TestP6xMeshPublishHeadNotEnoughWitnesses(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := NewMeshDomain("d", kp)
	w, _ := lane1MeshWitness(t)
	two := 2
	_, err = d.PublishHead([]*MeshWitness{w}, 1, &two)
	if err == nil || err.Error() != "publishHead: not enough witnesses" {
		t.Fatalf("got %v", err)
	}
}

// Evidence points at the first place a commitment sits in the log.
func TestP6xMeshEvidenceFirstIndex(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := NewMeshDomain("d", kp)
	cp := map[string]any{"id": "c1", "issuer": "i1"}
	h, err := CapHash(cp)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := d.log.AppendCommitment(h); err != nil {
			t.Fatal(err)
		}
	}
	head, err := d.PublishHead(nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := d.Evidence(cp, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	incl, _ := ev["inclusion"].(map[string]any)
	if incl["index"] != jsNumber(0) {
		t.Fatalf("inclusion: %v", incl)
	}
}
