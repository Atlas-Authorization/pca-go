package pca

import (
	"testing"
	"time"
)

// The read lock taken by IsIntentRevoked is released: a writer is not blocked afterwards.
func TestM6xIsIntentRevokedReleasesTheReadLock(t *testing.T) {
	st := NewRevocationState()
	if IsIntentRevoked(st, "x") {
		t.Fatal("nothing is revoked yet")
	}
	done := make(chan struct{})
	go func() {
		st.mu.Lock()
		st.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the read lock was never released")
	}
}

// An iat of negative infinity is no numeric iat.
func TestM6xReceiveSETNegativeInfiniteIat(t *testing.T) {
	pl := `{"events":{"` + SetEventTypes["grantRevoked"] + `":{"grant_ref":"g"}},"iss":"i","jti":"j3","aud":"a","iat":-1e999}`
	set, err := SignCompactEdDSA(rawJSON(`{"alg":"EdDSA","typ":"secevent+jwt"}`), rawJSON(pl), l12Seed)
	if err != nil {
		t.Fatal(err)
	}
	if r := ReceiveSET(set, l12Pub, l12RecvOpts(1e9)); r.Code != "iat_missing" {
		t.Fatalf("iat of -Infinity: %v", r)
	}
}
