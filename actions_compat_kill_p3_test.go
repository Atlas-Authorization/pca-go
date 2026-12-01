package pca

import "testing"

func TestP3xCompatPPMNonNumberIsOne(t *testing.T) {
	if p := compatPPM(nil); p != 1_000_000 {
		t.Fatalf("ppm %d", p)
	}
	if r := ActionBlastOfFloat(nil); r["radius"] != "global" {
		t.Fatalf("%v", r)
	}
}
