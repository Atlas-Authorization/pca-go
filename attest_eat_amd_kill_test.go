package pca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"
)

func TestLane8EatCertToDerRefusals(t *testing.T) {
	if _, err := eatCertToDer("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"); err == nil || err.Error() != "PEM certificate is malformed" {
		t.Errorf("undecodable PEM body: %v", err)
	}
	if _, err := eatCertToDer(5); err == nil || err.Error() != "a certificate is DER bytes or a PEM string" {
		t.Errorf("not bytes or a string: %v", err)
	}
	if b, err := eatCertToDer([]byte{1, 2}); err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Errorf("DER bytes: %v %v", b, err)
	}
}

func TestLane8EatDerToPemLineWidth(t *testing.T) {
	der := bytes.Repeat([]byte{0xab}, 100)
	b := base64.StdEncoding.EncodeToString(der)
	want := "-----BEGIN CERTIFICATE-----\n" + b[:64] + "\n" + b[64:128] + "\n" + b[128:] + "\n-----END CERTIFICATE-----\n"
	if got := eatDerToPem(der); got != want {
		t.Errorf("PEM lines are 64 characters wide:\n%q\nwant\n%q", got, want)
	}
}

func TestLane8EatOr(t *testing.T) {
	if eatOr(nil, "d") != "d" || eatOr("", "d") != "d" || eatOr("x", "d") != "x" || eatOr(5, "d") != 5 {
		t.Error("eatOr is the default only for nil and the empty string")
	}
}

// lane8AmdReport is a signed SEV-SNP report with the given version, guest policy and measurement.
func lane8AmdReport(t *testing.T, key *ecdsa.PrivateKey, meas []byte, version uint32, policy uint64) []byte {
	t.Helper()
	raw := make([]byte, snpReportLen)
	binary.LittleEndian.PutUint32(raw[0:], version)
	binary.LittleEndian.PutUint64(raw[snpOffPolicy:], policy)
	binary.LittleEndian.PutUint32(raw[snpOffSigAlgo:], 1)
	binary.LittleEndian.PutUint64(raw[snpOffReportedTcb:], g13amdTcb)
	copy(raw[snpOffMeasurement:], meas)
	copy(raw[snpOffChipID:], g13amdChip)
	put := func(off int, v *big.Int) {
		be := v.FillBytes(make([]byte, 48))
		for i := range be {
			raw[off+i] = be[47-i]
		}
	}
	for i := 0; i < 64; i++ {
		r, s, err := ecdsa.Sign(rand.Reader, key, sha384Sum(raw[:snpOffSignedEnd]))
		if err != nil {
			t.Fatal(err)
		}
		put(snpOffSigR, r)
		put(snpOffSigS, s)
		if raw[snpOffSigR+47] != 0 && raw[snpOffSigS+47] != 0 && raw[snpOffSigS+1] != 0 {
			return raw
		}
	}
	t.Fatal("no signature with non-zero edge bytes")
	return nil
}

func lane8AmdOpts(f *g13amdChain, extra map[string]any) map[string]any {
	o := map[string]any{"vcek": f.vcekDer, "ask": f.askPEM, "ark": f.arkPEM, "trustAnchorArkSpkiSha384": f.pin, "nowMs": float64(g13amdNow)}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func TestLane8EatAmdDebugPolicyNeedsOptIn(t *testing.T) {
	f := g13amdNew(t)
	meas := bytes.Repeat([]byte{0x3c}, 48)
	raw := lane8AmdReport(t, f.vcekKey, meas, 2, snpPolicyDebugBit)
	if r := eatVerifyAmd(raw, lane8AmdOpts(f, nil)); r["ok"] != false {
		t.Errorf("a debug guest without allowDebug must be refused: %v", r)
	}
	r := eatVerifyAmd(raw, lane8AmdOpts(f, map[string]any{"allowDebug": true}))
	if r["ok"] != true {
		t.Fatalf("allowDebug admits a debug guest: %v", r)
	}
	ev, _ := r["evidence"].(map[string]any)
	if ev["debug"] != true || fmt.Sprint(ev["version"]) != "2" {
		t.Errorf("evidence: %v", ev)
	}
}

func TestLane8EatAmdOptionMeasurementDefaultsToClaimed(t *testing.T) {
	f := g13amdNew(t)
	meas := bytes.Repeat([]byte{0x3c}, 48)
	raw := lane8AmdReport(t, f.vcekKey, meas, 2, 0)
	amd := map[string]any{"rawReport": raw, "vcek": f.vcekDer, "ask": f.askPEM, "ark": f.arkPEM, "trustAnchorArkSpkiSha384": f.pin}
	claims := func(m string) map[string]any {
		return map[string]any{"measured": map[string]any{"runtime_measurement": m}}
	}
	if r := eatVerifyAmdOption(claims(toHexLower(meas)), amd, float64(g13amdNow)); r["ok"] != true {
		t.Fatalf("the claimed measurement is the report's: %v", r)
	}
	if r := eatVerifyAmdOption(claims(toHexLower(bytes.Repeat([]byte{0x01}, 48))), amd, float64(g13amdNow)); r["ok"] != false {
		t.Errorf("a claimed measurement the report does not carry must be refused: %v", r)
	}
}
