package pca

import (
	"errors"
	"fmt"
	"testing"
)

func TestM4xBuildPackSurfacesADefDigestFailure(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.0", nil)
	old := packDefDigest
	defer func() { packDefDigest = old }()
	packDefDigest = func(map[string]any) (string, error) { return "", errors.New("m4x digest") }
	pack, _, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	if err == nil || err.Error() != "m4x digest" || pack != nil {
		t.Fatalf("%v %v", pack, err)
	}
}

func TestM4xBuildPackSurfacesASigningFailure(t *testing.T) {
	a, seed := n3yPackArgs(t, "1.0.0", nil)
	old := signBodyFault
	defer func() { signBodyFault = old }()
	signBodyFault = func(domain string) error {
		if domain == packSigDomain {
			return errors.New("m4x sign")
		}
		return nil
	}
	pack, _, err := ActionBuildPack(ActionPackBuild{Args: a, Seed: seed})
	if err == nil || err.Error() != "m4x sign" || pack != nil {
		t.Fatalf("%v %v", pack, err)
	}
}

// Exactly 4096 defs stay inline unless sharding is asked for; the limit is inclusive.
func TestM4xBuildPackKeeps4096DefsInline(t *testing.T) {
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
	defs := make([]any, 4096)
	for i := range defs {
		d := deepCopy(base).(map[string]any)
		d["verb"] = fmt.Sprintf("m4x.v%04d", i)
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
	body, isList := pack["defs"].([]any)
	if !isList || len(body) != 4096 || len(shards) != 0 {
		t.Fatalf("4096 defs stay inline: %T %d shards", pack["defs"], len(shards))
	}
}

func m4xMapsOf(l []any) []map[string]any {
	out := make([]map[string]any, len(l))
	for i, x := range l {
		out[i] = x.(map[string]any)
	}
	return out
}
