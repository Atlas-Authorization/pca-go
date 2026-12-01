package pca

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestM4xEatEvidenceFromReportIsDecimalAndDebugBitExact(t *testing.T) {
	r := &SevSnpReport{Version: 12, GuestSvn: 99, ReportedTcb: 18446744073709551615, Measurement: []byte{0xab, 0x01}, ChipID: []byte{0xff}, Policy: 1 << 19}
	want := map[string]any{"version": json.Number("12"), "measurement": "ab01", "reported_tcb": "18446744073709551615", "guest_svn": json.Number("99"), "chip_id": "ff", "debug": true}
	if got := EatEvidenceFromReport(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for label, policy := range map[string]uint64{"no bits": 0, "bit 0": 1, "bit 18": 1 << 18, "bit 20": 1 << 20} {
		r.Policy = policy
		if got := EatEvidenceFromReport(r)["debug"]; got != false {
			t.Errorf("%s: debug %v", label, got)
		}
	}
}
