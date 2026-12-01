package pca

import "testing"

func TestP7xThresholdMessageMustBeAString(t *testing.T) {
	// signed over the empty message, so a non-string threshold_message must not be read as ""
	e, _ := signedShare(t, "agent", []byte{})
	e["threshold_message"] = 5.0
	if VerifyThresholdShare(e) {
		t.Fatal("a non-string threshold_message was read as the empty message")
	}
}
