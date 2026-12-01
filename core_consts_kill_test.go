package pca

import "testing"

func TestCoreConstantsHaveTheirSpecifiedValues(t *testing.T) {
	memo := ChainMemoDefaultMaxEntries
	if memo != 10_000 {
		t.Fatalf("chain memo default %d", memo)
	}
	if ValidThresholds != [3]int{1, 2, 3} {
		t.Fatalf("thresholds %v", ValidThresholds)
	}
	w := WorkflowLimits
	for name, p := range map[string][2]int{"Steps": {w.Steps, 64}, "Edges": {w.Edges, 256}, "Deps": {w.Deps, 16}, "Labels": {w.Labels, 16},
		"Fields": {w.Fields, 32}, "Cost": {w.Cost, 8}, "ID": {w.ID, 64}} {
		if p[0] != p[1] {
			t.Fatalf("workflow limit %s is %d, want %d", name, p[0], p[1])
		}
	}
	max := LessCat1SignatureMaxBytes
	if max != 1329 {
		t.Fatalf("less max %d", max)
	}
}

func TestLessCat1VerifyWithoutAndWithABackend(t *testing.T) {
	old := lessCat1Verify
	defer func() { lessCat1Verify = old }()
	lessCat1Verify = nil
	if LessCat1Verify([]byte("pk"), []byte("m"), []byte("s")) {
		t.Fatal("no backend must report false")
	}
	var gp, gm, gs string
	lessCat1Verify = func(pk, msg, sig []byte) bool { gp, gm, gs = string(pk), string(msg), string(sig); return true }
	if !LessCat1Verify([]byte("pk"), []byte("m"), []byte("s")) || gp != "pk" || gm != "m" || gs != "s" {
		t.Fatal("the backend verdict and arguments must pass through")
	}
}
