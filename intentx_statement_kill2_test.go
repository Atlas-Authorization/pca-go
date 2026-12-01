package pca

import "testing"

// A seed that is not 32 base64url bytes is refused with the reference's message.
func TestP2xSignIntentRefusesBadSeed(t *testing.T) {
	defer func() {
		r := recover()
		e, ok := r.(error)
		if !ok || e.Error() != "secret key must be a 32-byte seed" {
			t.Fatalf("recovered %v", r)
		}
	}()
	ixSignIntent(n6xUncanonStatement(), "short")
}
