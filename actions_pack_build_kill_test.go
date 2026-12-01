package pca

import (
	"errors"
	"fmt"
	"testing"
)

func packKillDefs(n int, typ string) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = map[string]any{"verb": fmt.Sprintf("v%d", i), "resource": map[string]any{"type": typ}}
	}
	return out
}

func TestPackKillShardDefsDefaultSizeAndFamilies(t *testing.T) {
	// the default shard size is 512: 512 defs fit one shard, 513 split into two
	one, err := ActionShardDefs(packKillDefs(512, "a.b"), nil)
	if err != nil || len(one) != 1 || one[0]["name"] != "a" || len(one[0]["defs"].([]any)) != 512 {
		t.Fatalf("512: %v %v", err, one)
	}
	two, err := ActionShardDefs(packKillDefs(513, "a.b"), nil)
	if err != nil || len(two) != 2 || two[0]["name"] != "a-1" || two[1]["name"] != "a-2" ||
		len(two[0]["defs"].([]any)) != 512 || len(two[1]["defs"].([]any)) != 1 {
		t.Fatalf("513: %v %v", err, two)
	}
	// a resource type without a dot is its own family, and the scan stops at the end of the string
	plain, err := ActionShardDefs(packKillDefs(2, "plain"), nil)
	if err != nil || len(plain) != 1 || plain[0]["name"] != "plain" {
		t.Fatalf("no dot: %v %v", err, plain)
	}
	// a huge size is clamped, not rejected
	big := 1e12
	if got, err := ActionShardDefs(packKillDefs(3, "a.b"), &big); err != nil || len(got) != 1 || len(got[0]["defs"].([]any)) != 3 {
		t.Fatalf("huge size: %v %v", err, got)
	}
	// the size limits
	for _, bad := range []float64{0, -1, 0.5, 9007199254740992} {
		b := bad
		_, err := ActionShardDefs(packKillDefs(1, "a"), &b)
		var ce *CodedError
		if !errors.As(err, &ce) || ce.Code != "bad_shard_size" {
			t.Errorf("size %v: %v", bad, err)
		}
	}
	for _, ok := range []float64{1, 9007199254740991} {
		o := ok
		if _, err := ActionShardDefs(packKillDefs(1, "a"), &o); err != nil {
			t.Errorf("size %v refused: %v", ok, err)
		}
	}
}

func TestPackKillBuildRefusesAnEmptyPack(t *testing.T) {
	_, _, err := ActionBuildPack(ActionPackBuild{Args: map[string]any{"ns": "x", "version": "1.0.0", "kid": "k", "defs": []any{}}, Seed: make([]byte, 32)})
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "empty_pack" || ce.Msg != "a pack has at least one def" {
		t.Fatalf("empty: %v", err)
	}
}

func TestPackKillStatementPayloadRefusesWhatCannotBeDigested(t *testing.T) {
	p := map[string]any{"ns": "x", "version": "1.0.0", "root": "r", "prev": nil, "junk": make(chan int)}
	if _, err := ActionPackStatementPayload(p); err == nil {
		t.Fatal("an undigestable pack produced a statement")
	}
}
