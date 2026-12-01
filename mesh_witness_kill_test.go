package pca

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const lane1MeshSurrogate = "\xed\xa0\x80"

func TestLane1MeshLogRefusals(t *testing.T) {
	if _, err := MerkleLogOf([]string{"a", ""}); err == nil {
		t.Fatal("an empty commitment must fail the rebuild")
	}
	l := NewMerkleLog()
	if i, err := l.AppendCommitment(""); err == nil || i != 0 {
		t.Fatalf("empty commit: %d %v", i, err)
	}
	l.AppendCommitment("a")
	if i, err := l.AppendCommitment(lane1MeshSurrogate); err == nil || i != 0 || l.Size() != 1 {
		t.Fatalf("lone surrogate commit: %d %v size %d", i, err, l.Size())
	}
	for _, size := range []int{-1, 2} {
		if r, err := l.RootAt(size); err == nil || r != "" {
			t.Fatalf("RootAt(%d) = %q %v", size, r, err)
		}
	}
	if r, err := l.RootAt(1); err != nil || r != l.Root() {
		t.Fatalf("RootAt(1) = %q %v", r, err)
	}
}

func TestLane1MeshRevocationSetIdempotenceAndNonMembershipErrors(t *testing.T) {
	s := NewRevocationSet()
	if !s.Revoke("a") || s.Revoke("a") {
		t.Fatal("Revoke must report only a new revocation")
	}
	s.Revoke(lane1MeshSurrogate)
	if _, err := s.NonMembershipProof("b"); err == nil {
		t.Fatal("a non-canonical id in the set must fail the proof")
	}
}

func TestLane1MeshEvidenceUnknownHead(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := NewMeshDomain("d", kp)
	if _, err := d.Evidence(map[string]any{}, map[string]any{"sig": "nope"}, nil); err == nil || err.Error() != "evidence: unknown head" {
		t.Fatalf("got %v", err)
	}
}

func lane1MeshKV(t *testing.T, key string) (*KvMeshWitnessStore, *MemoryAtomicKV) {
	t.Helper()
	kv := NewMemoryAtomicKV()
	s, err := NewKvMeshWitnessStore(kv, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, kv
}

func TestLane1MeshKvStoreConstruction(t *testing.T) {
	if s, err := NewKvMeshWitnessStore(nil, ""); err == nil || s != nil {
		t.Fatalf("a nil kv must be refused: %v", err)
	}
	s, kv := lane1MeshKV(t, "")
	if err := s.Save(map[string]any{"seen": []any{}}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := kv.Get(KvMeshWitnessDocKey); !ok {
		t.Fatal("the default key must be used")
	}
	s2, kv2 := lane1MeshKV(t, "custom-key")
	if err := s2.Save(map[string]any{"seen": []any{}}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := kv2.Get("custom-key"); !ok {
		t.Fatal("the given key must be used")
	}
	if _, ok, _ := kv2.Get(KvMeshWitnessDocKey); ok {
		t.Fatal("the default key must not be used when one is given")
	}
}

type lane1MeshStubKV struct {
	val []byte
	ok  bool
	err error
}

func (k lane1MeshStubKV) Get(string) ([]byte, bool, error)     { return k.val, k.ok, k.err }
func (k lane1MeshStubKV) Update(string, func([]byte) []byte) error { return nil }

func TestLane1MeshKvStoreLoad(t *testing.T) {
	boom := errors.New("boom")
	s, _ := NewKvMeshWitnessStore(lane1MeshStubKV{ok: true, err: boom}, "")
	if st, err := s.Load(); !errors.Is(err, boom) || st != nil {
		t.Fatalf("a read failure must be returned: %v %v", st, err)
	}
	s, _ = NewKvMeshWitnessStore(lane1MeshStubKV{}, "")
	if st, err := s.Load(); err != nil || st != nil {
		t.Fatalf("a never-written store loads nil: %v %v", st, err)
	}
	s, _ = lane1MeshKV(t, "")
	want := map[string]any{"seen": []any{}}
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	st, err := s.Load()
	if err != nil || st == nil || len(st["seen"].([]any)) != 0 {
		t.Fatalf("round trip: %v %v", st, err)
	}
}

func TestLane1MeshKvStoreRefusesDamagedDocuments(t *testing.T) {
	put := func(doc string) *KvMeshWitnessStore {
		s, kv := lane1MeshKV(t, "")
		kv.Update(KvMeshWitnessDocKey, func([]byte) []byte { return []byte(doc) })
		return s
	}
	if _, err := put(`{"v":2,"state":{"seen":[]},"digest":"x"}`).Load(); err == nil || !strings.Contains(err.Error(), "unexpected shape") {
		t.Fatalf("shape: %v", err)
	}
	if _, err := put(`{"v":1,"state":{"seen":[]},"digest":"AAAA"}`).Load(); err == nil || !strings.Contains(err.Error(), "fails its digest") {
		t.Fatalf("digest: %v", err)
	}
	if _, err := put(`not json`).Load(); err == nil {
		t.Fatal("garbage must be refused")
	}
}

func TestLane1MeshStoresRefuseNonCanonicalState(t *testing.T) {
	bad := map[string]any{"k": lane1MeshSurrogate}
	s, _ := lane1MeshKV(t, "")
	if err := s.Save(bad); err == nil {
		t.Fatal("kv store must refuse a state that cannot be canonicalized")
	}
	f := NewFileMeshWitnessStore(filepath.Join(t.TempDir(), "state.json"))
	if err := f.Save(bad); err == nil {
		t.Fatal("file store must refuse a state that cannot be canonicalized")
	}
}

func TestLane1MeshFileStoreFailures(t *testing.T) {
	dir := t.TempDir()
	f := NewFileMeshWitnessStore(filepath.Join(dir, "missing-dir", "state.json"))
	if err := f.Save(map[string]any{"seen": []any{}}); err == nil || !strings.Contains(err.Error(), "could not write the state file") {
		t.Fatalf("save into a missing directory: %v", err)
	}
	if st, err := NewFileMeshWitnessStore(filepath.Join(dir, "never")).Load(); err != nil || st != nil {
		t.Fatalf("a missing file loads nil: %v %v", st, err)
	}
	asDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := NewFileMeshWitnessStore(asDir).Load(); err == nil || st != nil {
		t.Fatalf("an unreadable state file must fail the load: %v %v", st, err)
	}
	ok := NewFileMeshWitnessStore(filepath.Join(dir, "state.json"))
	if err := ok.Save(map[string]any{"seen": []any{}}); err != nil {
		t.Fatal(err)
	}
	if st, err := ok.Load(); err != nil || st == nil {
		t.Fatalf("round trip: %v %v", st, err)
	}
}

func lane1MeshReq(t *testing.T, kp *KeyPair, revIDs []string, ts float64) map[string]any {
	t.Helper()
	set := NewRevocationSet(revIDs...)
	h := map[string]any{"domain": kp.Public, "size": jsNumber(0), "root": "", "rev_root": set.Root(),
		"rev_size": jsNumber(float64(set.Size())), "timestamp": jsNumber(ts)}
	m, ok := meshMsg(meshHeadDomain, h)
	if !ok {
		t.Fatal("head not canonical")
	}
	ids := make([]any, len(revIDs))
	for i, r := range revIDs {
		ids[i] = r
	}
	return map[string]any{"head": map[string]any{"head": h, "sig": b64.EncodeToString(kp.Sign(m)), "cosigs": []any{}}, "rev_ids": ids}
}

func lane1MeshWitness(t *testing.T) (*MeshWitness, *KeyPair) {
	t.Helper()
	wk, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dk, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewMeshWitness(wk, MeshWitnessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return w, dk
}

func TestLane1MeshWitnessRefusesMismatchedRevocationList(t *testing.T) {
	w, dk := lane1MeshWitness(t)
	req := lane1MeshReq(t, dk, []string{"a", "b"}, 1)
	req["rev_ids"] = []any{"a", "c"}
	if _, err := w.Cosign(req); err == nil || !strings.Contains(err.Error(), "revocation list does not match head") {
		t.Fatalf("same size, different root: %v", err)
	}
	if _, err := w.Cosign(lane1MeshReq(t, dk, []string{"a", "b"}, 1)); err != nil {
		t.Fatalf("honest request: %v", err)
	}
}

func TestLane1MeshWitnessRefusesDroppedRevocation(t *testing.T) {
	w, dk := lane1MeshWitness(t)
	if _, err := w.Cosign(lane1MeshReq(t, dk, []string{"a"}, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Cosign(lane1MeshReq(t, dk, []string{"b", "c"}, 2)); err == nil || !strings.Contains(err.Error(), "drops a previously cosigned revocation") {
		t.Fatalf("dropped revocation: %v", err)
	}
	if _, err := w.Cosign(lane1MeshReq(t, dk, []string{"a", "b"}, 3)); err != nil {
		t.Fatalf("a superset must be cosigned: %v", err)
	}
}

func TestLane1MeshWitnessRevocationListLengthBound(t *testing.T) {
	w, dk := lane1MeshWitness(t)
	req := lane1MeshReq(t, dk, []string{"x"}, 1)
	ids := make([]any, 1_000_001)
	for i := range ids {
		ids[i] = "x"
	}
	req["rev_ids"] = ids
	if _, err := w.Cosign(req); err == nil || !strings.Contains(err.Error(), "malformed revocation list") {
		t.Fatalf("one over the bound: %v", err)
	}
	req["rev_ids"] = ids[:1_000_000]
	if _, err := w.Cosign(req); err != nil {
		t.Fatalf("exactly at the bound: %v", err)
	}
}
