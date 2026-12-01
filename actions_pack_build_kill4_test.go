package pca

import (
	"fmt"
	"testing"
)

func TestP1xShardDefsFamilyOfATypeThatStartsWithADot(t *testing.T) {
	parts, err := ActionShardDefs(packKillDefs(1, ".a.b"), nil)
	if err != nil || len(parts) != 1 || parts[0]["name"] != "" {
		t.Fatalf("the family is the empty text before the first dot: %v %v", parts, err)
	}
}

func TestP1xBuildPackNullPrevIsNoPrev(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.0", nil)
	a["prev"] = nil
	pack, _, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	if err != nil || pack["prev"] != nil {
		t.Fatalf("a null prev starts a chain: %v %v", pack["prev"], err)
	}
}

// One def over 4096 shards the pack without being asked.
func TestP1xBuildPackShardsMoreThan4096Defs(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.0", nil)
	var base map[string]any
	for _, d := range ActionBuiltinDefs() {
		if d["verb"] == "gmail.draft" {
			base = d
		}
	}
	if base == nil {
		t.Fatal("the built-in gmail.draft def is missing")
	}
	defs := make([]any, 4097)
	for i := range defs {
		d := deepCopy(base).(map[string]any)
		d["verb"] = fmt.Sprintf("p1x.v%04d", i)
		defs[i] = d
	}
	signed, err := ActionSignBuiltins("kill-reviewer", killFixKey("reviewer").Seed(), jsNumber(float64(killFixNow)), nil, m4xMapsOf(defs))
	if err != nil {
		t.Fatal(err)
	}
	for i := range defs {
		defs[i] = signed[i]
	}
	a["defs"] = defs
	pack, shards, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if _, isMap := pack["defs"].(map[string]any); !isMap || len(shards) == 0 {
		t.Fatalf("4097 defs are sharded: %T %d shards", pack["defs"], len(shards))
	}
}
