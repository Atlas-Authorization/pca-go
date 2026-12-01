package pca

import "testing"

// A revoked grant is a revoked-kind denial, neither an authn nor a replay one.
func TestN6yAuthorizeExecutionRevokedKind(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	opts.IsRevoked = func(_, _ map[string]any) (bool, error) { return true, nil }
	d := AuthorizeExecution(p, op, opts)
	if d.Allow || d.Kind != ExecutionDenyRevoked || d.Status != 403 || d.Checks["revocation"] != "fail" {
		t.Fatalf("%+v", d)
	}
}

// The caller's allowed suites replace the default: an ed25519 proof is refused when ed25519 is not allowed.
func TestN6yAuthorizeExecutionAllowedSuitesAreHonoured(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	opts.AllowedSuites = []string{"ml-dsa-65"}
	if d := AuthorizeExecution(p, op, opts); d.Allow {
		t.Fatalf("ed25519 is not an allowed suite: %+v", d)
	}
	p, _, op, opts = l14Exec(t, nil)
	opts.AllowedSuites = []string{"ed25519"}
	if d := AuthorizeExecution(p, op, opts); !d.Allow {
		t.Fatalf("ed25519 allowed: %+v", d)
	}
}
