package pca

import (
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestAgentKillSafeIntegerBoundary(t *testing.T) {
	if got := badUTF8(reflect.ValueOf(float64(9007199254740991)), 0); got != "" {
		t.Errorf("2^53-1 is a safe integer: %q", got)
	}
	if got := badUTF8(reflect.ValueOf(float64(-9007199254740991)), 0); got != "" {
		t.Errorf("-(2^53-1) is a safe integer: %q", got)
	}
	if got := badUTF8(reflect.ValueOf(float64(9007199254740992)), 0); got != "integer outside the safe range (|n| > 2^53-1)" {
		t.Errorf("2^53: %q", got)
	}
}

type agentKillFailReader struct{}

var errAgentKillRand = errors.New("entropy source down")

func (agentKillFailReader) Read([]byte) (int, error) { return 0, errAgentKillRand }

func TestAgentKillFnDsaKeygenSeedAndFailures(t *testing.T) {
	for _, fam := range []string{"FN-DSA-512", "FN-DSA-1024"} {
		// whatever the backend situation, a 32-byte seed buffer is made (a bad length would panic)
		_, _ = GeneratePqKeyPair(fam)
	}
	saved := rand.Reader
	rand.Reader = agentKillFailReader{}
	defer func() { rand.Reader = saved }()
	for _, fam := range []string{"FN-DSA-512", "ML-DSA-65"} {
		if _, err := GeneratePqKeyPair(fam); !errors.Is(err, errAgentKillRand) {
			t.Errorf("%s: a failing entropy source gave %v", fam, err)
		}
	}
}

func TestAgentKillFnDsaFromSeedGoesThroughTheFnDsaPath(t *testing.T) {
	_, err := GeneratePqKeyPairFromSeed("FN-DSA-512", make([]byte, 32))
	if err != nil && !strings.HasSuffix(err.Error(), ": fn-dsa-512") && !strings.Contains(err.Error(), "FN-DSA") {
		t.Errorf("unexpected error: %v", err)
	}
	if err != nil && strings.HasSuffix(err.Error(), ": FN-DSA-512") {
		t.Errorf("the family fell through to the generic lookup: %v", err)
	}
}
