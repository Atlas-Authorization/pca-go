package pca

import (
	"reflect"
	"strings"
	"testing"
)

// Only maa-signing-spki tombstones are collected, grouped by their label.
func TestP6xMaaPinsRevokedSigningOnly(t *testing.T) {
	ed := l2gEd(t)
	nb := int64(1_795_000_000_000)
	rs := l2gEntry("maa-signing-spki", strings.Repeat("e", 64), l2fIss)
	rs["revoked"] = true
	rr := l2gEntry("maa-chain-root-spki", strings.Repeat("f", 64), "other")
	rr["revoked"] = true
	body := map[string]any{"version": int64(1), "issuedAt": nb, "notBefore": nb, "expiresAt": nb + 86_400_000, "entries": []any{
		l2gEntry("maa-signing-spki", strings.Repeat("a", 64), l2fIss),
		l2gEntry("maa-chain-root-spki", strings.Repeat("c", 64), "root"),
		l2gEntry("maa-chain-intermediate-spki", strings.Repeat("d", 64), "mid"),
		l2gEntry("attest-corroboration", strings.Repeat("b", 64), "vantages=3;method=m"), rs, rr}}
	man, err := SignAllowlistManifest(body, "op", "ed25519", ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := evaluateMaaPins(BuiltinMaaPinsSource{Manifest: man, IssuerKeys: l2gKeys(ed)}, nb)
	if e.err != "" {
		t.Fatal(e.err)
	}
	want := map[string][]string{l2fIss: {strings.Repeat("e", 64)}}
	if !reflect.DeepEqual(e.value.RevokedSigningSpkis, want) {
		t.Fatalf("%v", e.value.RevokedSigningSpkis)
	}
}
