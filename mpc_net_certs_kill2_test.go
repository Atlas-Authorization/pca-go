package pca

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"runtime"
	"strings"
	"testing"
)

// n5xSerialReader serves all-ones bytes to the serial draw (a frame of crypto/rand.Int on the stack) and real randomness elsewhere.
type n5xSerialReader struct{}

func (n5xSerialReader) Read(p []byte) (int, error) {
	pcs := make([]uintptr, 48)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, "crypto/rand.Int") {
			for i := range p {
				p[i] = 0xff
			}
			return len(p), nil
		}
		if !more {
			break
		}
	}
	return rand.Read(p)
}

// The certificate serial is drawn below 2^120: an all-ones draw gives 2^120 - 1 (120 bits).
func TestN5xGenerateIdentitySerialIs120Bits(t *testing.T) {
	_, certPEM, err := MpcGenerateIdentity("n5x", n5xSerialReader{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(certPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.SerialNumber.BitLen() != 120 {
		t.Fatalf("serial has %d bits", c.SerialNumber.BitLen())
	}
}
