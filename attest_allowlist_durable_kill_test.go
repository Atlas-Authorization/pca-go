package pca

import (
	"errors"
	"strings"
	"testing"
)

// alDurKillKv wraps a store to fail Get or to hide the stored mark from Get (a concurrent writer racing the verifier).
type alDurKillKv struct {
	DurableStateKv
	getErr  error
	hideGet bool
}

func (k alDurKillKv) Get(key string) (any, bool, error) {
	if k.getErr != nil {
		return nil, false, k.getErr
	}
	if k.hideGet {
		return nil, false, nil
	}
	return k.DurableStateKv.Get(key)
}

func alDurKillManifest(t *testing.T, issuer string, version int64) (map[string]any, VerifyAllowlistOptions) {
	t.Helper()
	ed, err := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 2)))
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"version": version, "issuedAt": int64(10), "notBefore": int64(10), "expiresAt": int64(1000), "entries": []any{
		map[string]any{"kind": "tdx-mrtd", "value": strings.Repeat("ab", 48), "label": "a"},
	}}
	man, err := SignAllowlistManifest(body, issuer, "ed25519", ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return man, VerifyAllowlistOptions{IssuerKeys: map[string]AllowlistIssuerKey{issuer: {Alg: "ed25519", EdPub: ed.Public}}, NowMs: 100}
}

func TestAllowlistDurableKillCorruptVersionWithValidDigest(t *testing.T) {
	man, opts := alDurKillManifest(t, "op", 6)
	kv := CreateMemoryDurableKv()
	if err := kv.Set("allowlist/op", map[string]any{"version": "5", "digest": strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	if r := VerifyAllowlistDurable(man, opts, kv); r.OK || r.Code != "malformed" || r.Reason != "persisted allowlist high-water mark is corrupt" {
		t.Fatalf("a non-integer stored version is corrupt: %+v", r)
	}
	if err := kv.Set("allowlist/op", map[string]any{"version": 2.5, "digest": strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	if r := VerifyAllowlistDurable(man, opts, kv); r.OK || r.Code != "malformed" {
		t.Fatalf("a fractional stored version is corrupt: %+v", r)
	}
}

func TestAllowlistDurableKillIssuerLengthBoundary(t *testing.T) {
	long := strings.Repeat("i", 200)
	man, opts := alDurKillManifest(t, long, 1)
	if r := VerifyAllowlistDurable(man, opts, CreateMemoryDurableKv()); !r.OK {
		t.Fatalf("a 200-char issuer is accepted: %+v", r)
	}
	over := strings.Repeat("i", 201)
	r := VerifyAllowlistDurable(map[string]any{"issuer": over}, opts, CreateMemoryDurableKv())
	if r.OK || r.Code != "malformed" || r.Reason != "issuer must be a string" {
		t.Fatalf("a 201-char issuer is refused by the store check: %+v", r)
	}
}

func TestAllowlistDurableKillStoreReadErrorIsRefused(t *testing.T) {
	man, opts := alDurKillManifest(t, "op", 3)
	kv := alDurKillKv{DurableStateKv: CreateMemoryDurableKv(), getErr: errors.New("disk on fire")}
	if r := VerifyAllowlistDurable(man, opts, kv); r.OK || r.Code != "malformed" || r.Reason != "disk on fire" {
		t.Fatalf("a failed read accepts nothing: %+v", r)
	}
}

func TestAllowlistDurableKillConcurrentSameVersionOtherBodyIsConflict(t *testing.T) {
	man, opts := alDurKillManifest(t, "op", 3)
	inner := CreateMemoryDurableKv()
	if err := inner.Set("allowlist/op", map[string]any{"version": 3, "digest": strings.Repeat("B", 43)}); err != nil {
		t.Fatal(err)
	}
	r := VerifyAllowlistDurable(man, opts, alDurKillKv{DurableStateKv: inner, hideGet: true})
	if r.OK || r.Code != "conflict" {
		t.Fatalf("the stored same-version record wins and is not ours: %+v", r)
	}
}
