package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestN7xNetworkTokenBindingMessageOfNothingFails(t *testing.T) {
	if _, err := NetworkTokenBindingMessage(nil); err == nil || !strings.Contains(err.Error(), "Cannot read properties of null") {
		t.Fatalf("%v", err)
	}
}

func TestN7xControlsFromLimitsRefusesUnspreadableMerchants(t *testing.T) {
	out, err := ControlsFromLimits(map[string]any{"categories": []any{}, "merchants": float64(5)}, map[string]any{"id": "g"})
	if err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

func TestN7xReconcileWithoutMetadataReadsUndefinedMembers(t *testing.T) {
	out, err := ReconcileNetworkSettlement(map[string]any{"pcactnDigest": "d"}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"ok": false, "reasons": []any{"pcactn_digest_missing", "pcactn_digest_mismatch"}}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("%v", out)
	}
}
