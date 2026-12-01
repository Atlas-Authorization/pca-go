package pca

import "testing"

func TestDriverVersionSlotHexLengthBoundary(t *testing.T) {
	s, err := DriverVersionSlotHex("123456.123456.12") // 16 bytes fills the slot
	if err != nil || len(s) != 32 {
		t.Fatalf("16-byte version: %q %v", s, err)
	}
	if _, err := DriverVersionSlotHex("123456.123456.1.1"); err == nil { // 17 bytes does not fit
		t.Fatal("a 17-byte version was accepted")
	}
}

func TestProjectAllowlistRefusesUnverifiedAndBadDriver(t *testing.T) {
	if p, err := ProjectAllowlist(AllowlistResult{}, 0); err == nil || p != nil {
		t.Fatalf("an unverified result projected: %v %v", p, err)
	}
	bad := AllowlistResult{OK: true, Body: map[string]any{"entries": []any{
		map[string]any{"kind": "nvidia-driver-version", "value": "not-a-version", "label": "l"}}}}
	if p, err := ProjectAllowlist(bad, 0); err == nil || p != nil {
		t.Fatalf("an invalid driver version projected: %v %v", p, err)
	}
}
