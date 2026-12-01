package pca

import (
	"bytes"
	"errors"
	"testing"
)

func n3yPackArgs(t *testing.T, version string, prev any) (map[string]any, []byte) {
	t.Helper()
	d := killFixAttestedDefs(t)
	a := map[string]any{"ns": "kill", "version": version, "kid": "k1", "stability": "stable", "defs": d.Defs,
		"source": map[string]any{"kind": "git", "uri": "https://example.test/p", "spec_digest": "s", "licence": "MIT", "licence_notes": ""}}
	if prev != nil {
		a["prev"] = prev
	}
	return a, bytes.Repeat([]byte{7}, 32)
}

func TestN3yPackShardMaxNullUsesDefault(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.0", nil)
	a["shard"] = map[string]any{"max": nil}
	pack, shards, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	if err != nil {
		t.Fatalf("a null max is the default size: %v", err)
	}
	dm, ok := pack["defs"].(map[string]any)
	if !ok || len(shards) == 0 || dm["shards"] == nil {
		t.Fatalf("shard requested: %v %v", pack["defs"], shards)
	}
}

func TestN3yPackPrevDigestFailureSurfaces(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.1", nil)
	prev := map[string]any{"ns": "kill", "version": "1.0.0", "defs": a["defs"], "junk": make(chan int)}
	a["prev"] = map[string]any{"pack": prev}
	_, want := packDigest(prev)
	if want == nil {
		t.Fatal("fixture: the previous pack must be undigestable")
	}
	_, _, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	var ce *CodedError
	if err == nil || errors.As(err, &ce) || err.Error() != want.Error() {
		t.Fatalf("want the digest error %v, got %v", want, err)
	}
}

func TestN3yVerifyUpgradeEqualVersionDoesNotIncrease(t *testing.T) {
	a1, seed := n3yPackArgs(t, "1.0.0", nil)
	p1, _, err := ActionBuildPack(ActionPackBuild{Args: a1, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := n3yPackArgs(t, "1.0.1", map[string]any{"pack": p1})
	p2, _, err := ActionBuildPack(ActionPackBuild{Args: a2, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	same := map[string]any{}
	for k, v := range p2 {
		same[k] = v
	}
	same["version"] = "1.0.0"
	same, err = ActionSignPack(same, "k1", seed, coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ActionPackKeyOf("k1", seed)
	if err != nil {
		t.Fatal(err)
	}
	if r := ActionVerifyUpgrade(p1, p2, []any{key}, nil, nil, nil); r != "" {
		t.Fatalf("a higher version upgrades: %q", r)
	}
	if r := ActionVerifyUpgrade(p1, same, []any{key}, nil, nil, nil); r != "the version does not increase" {
		t.Fatalf("an equal version is not an upgrade: %q", r)
	}
}
