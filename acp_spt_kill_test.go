package pca

import "testing"

func TestAcpSptHelpersKill(t *testing.T) {
	for in, want := range map[string]bool{
		"usd": true, "aaa": true, "zzz": true, "1bc": false, "a1c": false, "ab1": false, "Abc": false, "abC": false,
		"ab{": false, "ab`": false, "`bc": false, "{bc": false, "us": false, "usdd": false, "": false,
	} {
		if got := acpIsLowerCurrency(in); got != want {
			t.Errorf("currency %q: got %v", in, got)
		}
	}
	if acpIsLowerCurrency(3) || acpIsLowerCurrency(nil) {
		t.Error("non-string currency")
	}
	for in, want := range map[string]bool{
		"spt_a": true, "spt_z": true, "spt_A": true, "spt_Z": true, "spt_0": true, "spt_9": true, "spt__": true, "spt_aZ09_x": true,
		"spt_": false, "spt": false, "xpt_a": false, "spt_`": false, "spt_{": false, "spt_@": false, "spt_[": false,
		"spt_/": false, "spt_:": false, "spt_!a": false, "spt_a!": false, "spt_-": false, "": false,
	} {
		if got := acpIsSptID(in); got != want {
			t.Errorf("id %q: got %v", in, got)
		}
	}
	if acpIsSptID(4) || acpIsSptID(nil) {
		t.Error("non-string id")
	}
}
