package pca

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func fssBase() GuardianSignerOptions {
	share := make([]byte, 32)
	share[0] = 1
	return GuardianSignerOptions{Identifier: 1, Share: share, GroupPublicKey: bytes.Repeat([]byte{9}, 32), Threshold: 2,
		PolicyAuthorityPublicKey: bytes.Repeat([]byte{8}, 32), Rand: func() ([]byte, error) { return bytes.Repeat([]byte{7}, 32), nil }}
}

func TestGuardianSignerServiceOptionValidation(t *testing.T) {
	nan, inf, zero, neg := math.NaN(), math.Inf(1), 0.0, -5.0
	cases := []struct {
		name string
		edit func(o *GuardianSignerOptions)
		want string
	}{
		{"identifier", func(o *GuardianSignerOptions) { o.Identifier = 0 }, "GuardianSignerService: identifier must be a positive integer"},
		{"share", func(o *GuardianSignerOptions) { o.Share = o.Share[:31] }, "GuardianSignerService: share must be 32 bytes"},
		{"group", func(o *GuardianSignerOptions) { o.GroupPublicKey = o.GroupPublicKey[:31] }, "GuardianSignerService: groupPublicKey must be 32 bytes"},
		{"threshold", func(o *GuardianSignerOptions) { o.Threshold = 0 }, "GuardianSignerService: threshold must be a positive integer"},
		{"authority", func(o *GuardianSignerOptions) { o.PolicyAuthorityPublicKey = nil }, "GuardianSignerService: policyAuthorityPublicKey must be 32 bytes"},
		{"ttl nan", func(o *GuardianSignerOptions) { o.SessionTtlMs = &nan }, "GuardianSignerService: sessionTtlMs must be a positive finite number"},
		{"ttl inf", func(o *GuardianSignerOptions) { o.SessionTtlMs = &inf }, "GuardianSignerService: sessionTtlMs must be a positive finite number"},
		{"ttl zero", func(o *GuardianSignerOptions) { o.SessionTtlMs = &zero }, "GuardianSignerService: sessionTtlMs must be a positive finite number"},
		{"ttl negative", func(o *GuardianSignerOptions) { o.SessionTtlMs = &neg }, "GuardianSignerService: sessionTtlMs must be a positive finite number"},
	}
	for _, c := range cases {
		o := fssBase()
		c.edit(&o)
		if s, err := NewGuardianSignerService(o); err == nil || s != nil || err.Error() != c.want {
			t.Errorf("%s: %v, %v", c.name, s, err)
		}
	}
	if _, err := NewGuardianSignerService(fssBase()); err != nil {
		t.Fatalf("base options: %v", err)
	}
}

// A failing or short randomness draw in round 1 is reported as the refusal, with its own message.
func TestGuardianSignerServiceRound1RandomnessFailures(t *testing.T) {
	armed, calls := false, 0
	o := fssBase()
	o.Rand = func() ([]byte, error) {
		if !armed {
			return bytes.Repeat([]byte{7}, 32), nil
		}
		calls++
		return nil, errors.New("boom" + string(rune('0'+calls)))
	}
	s, err := NewGuardianSignerService(o)
	if err != nil {
		t.Fatal(err)
	}
	armed = true
	req := map[string]any{"typ": "pca.frost.round1.v1", "session_id": "s1"}
	if r := s.Round1(req); r["ok"] != false || r["reason"] != "boom1" {
		t.Fatalf("hiding draw: %v", r)
	}
	calls = 0
	o2 := fssBase()
	n := 0
	o2.Rand = func() ([]byte, error) {
		n++
		if n == 1 {
			return bytes.Repeat([]byte{7}, 32), nil
		}
		if n == 2 {
			return bytes.Repeat([]byte{7}, 32), nil
		}
		return nil, errors.New("boom-binding")
	}
	s2, err := NewGuardianSignerService(o2)
	if err != nil {
		t.Fatal(err)
	}
	n = 1
	if r := s2.Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "s2"}); r["ok"] != false || r["reason"] != "boom-binding" {
		t.Fatalf("binding draw: %v", r)
	}
	o3 := fssBase()
	k := 0
	o3.Rand = func() ([]byte, error) {
		k++
		if k <= 1 {
			return bytes.Repeat([]byte{7}, 32), nil
		}
		return make([]byte, 31), nil
	}
	s3, err := NewGuardianSignerService(o3)
	if err != nil {
		t.Fatal(err)
	}
	k = 1
	if r := s3.Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "s3"}); r["ok"] != false || r["reason"] != "frostCommit: nonce randomness must be 32 bytes" {
		t.Fatalf("short draw: %v", r)
	}
}
