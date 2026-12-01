package pca

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// stackFailReader serves real randomness except when a frame on the calling stack matches match; there it fails.
type stackFailReader struct {
	match string
	hit   bool
}

func (r *stackFailReader) Read(p []byte) (int, error) {
	pcs := make([]uintptr, 48)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, r.match) {
			r.hit = true
			return 0, errors.New("injected rng failure")
		}
		if !more {
			break
		}
	}
	return rand.Read(p)
}

func TestMpcGenerateIdentityRngFailureKill(t *testing.T) {
	t.Setenv("GODEBUG", "cryptocustomrand=1")
	for _, m := range []string{"crypto/ecdsa.GenerateKey", "crypto/rand.Int", "crypto/x509.CreateCertificate"} {
		r := &stackFailReader{match: m}
		k, c, err := MpcGenerateIdentity("n", r)
		if !r.hit {
			if m == "crypto/rand.Int" {
				t.Fatalf("serial generation must read the supplied rng")
			}
			t.Logf("runtime ignores the supplied rng for %s; failure path not injectable", m)
			continue
		}
		if err == nil || k != "" || c != "" {
			t.Fatalf("%s: want error and empty outputs, got err=%v key=%q cert=%q", m, err, k, c)
		}
		if !strings.Contains(err.Error(), "injected rng failure") {
			t.Fatalf("%s: wrong error %v", m, err)
		}
	}
}

func TestMpcFingerprintOfKill(t *testing.T) {
	_, certPEM, err := MpcGenerateIdentity("fp", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(certPEM))
	h := sha256.Sum256(b.Bytes)
	got, err := MpcFingerprintOf(certPEM)
	if err != nil || got != hex.EncodeToString(h[:]) {
		t.Fatalf("fingerprint %q err %v", got, err)
	}
	for _, bad := range []string{"", "not pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))} {
		fp, err := MpcFingerprintOf(bad)
		if err == nil || fp != "" || err.Error() != "not a PEM certificate" {
			t.Fatalf("bad %q: fp=%q err=%v", bad, fp, err)
		}
	}
}
