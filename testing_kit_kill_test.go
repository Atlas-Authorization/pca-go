package pca

import (
	"errors"
	"strings"
	"testing"
)

func tkKillPqLifted() map[string]any {
	return map[string]any{"cap_chain": []any{map[string]any{"alg": "ml-dsa-65"}}}
}

func TestTkKillFakeVerifyDefaultsToTheOwnAudience(t *testing.T) {
	a, err := TestAgent(TestAgentOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := MakePCActn(a, "refund", "stripe", map[string]any{"amount": jsNumber(10)}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := FakeVerify(p, FakeVerifyOptions{})
	if err != nil || !v.Allow {
		t.Fatalf("own audience: %+v %v", v, err)
	}
	other := "someone-else"
	v, err = FakeVerify(p, FakeVerifyOptions{Audience: &other})
	if err != nil || v.Allow || v.Checks["audience"] {
		t.Fatalf("forced audience: %+v %v", v, err)
	}
}

func TestTkKillLiftedPostQuantumRootIsNeverTrusted(t *testing.T) {
	v, err := FakeVerify(tkKillPqLifted(), FakeVerifyOptions{})
	want := "cap_chain: root suite needs a verifier-side PQ pin; a grant lifted from the artifact is never trusted for it"
	if err != nil || v.Allow || v.Reason != want || len(v.Checks) != 1 || v.Checks["cap_chain"] {
		t.Fatalf("got %+v %v", v, err)
	}
	_, err = ExpectVerifies(tkKillPqLifted(), FakeVerifyOptions{})
	if err == nil || err.Error() != "expectVerifies: PCActn was denied. failing checks: [cap_chain] — "+want {
		t.Fatalf("got %v", err)
	}
}

func TestTkKillFailingListsOnlyFailedChecksSorted(t *testing.T) {
	got := tkFailing(Verdict{Checks: map[string]bool{"b": false, "a": false, "ok": true}})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("got %v", got)
	}
	if got := tkFailing(Verdict{Checks: map[string]bool{"ok": true}}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestTkKillExpectVerifiesReturnsFakeVerifyErrors(t *testing.T) {
	if _, err := ExpectVerifies("not a pcactn", FakeVerifyOptions{}); !errors.Is(err, tkNoGrant) {
		t.Fatalf("got %v", err)
	}
}

func TestTkKillTamperFailuresReturnNothing(t *testing.T) {
	boom := errors.New("boom")
	out, err := Tamper(`{"a":1}`, func(rec map[string]any) error { return boom })
	if out != "" || !errors.Is(err, boom) {
		t.Fatalf("mutate error: %q %v", out, err)
	}
	out, err = Tamper(`{"a":1}`, func(rec map[string]any) error {
		rec["pad"] = strings.Repeat("a", MaxArtifactBytes+1)
		return nil
	})
	if out != "" || err == nil || err.Error() != ArtifactSizeReason {
		t.Fatalf("oversized re-encoding: %q %v", out, err)
	}
	out, err = Tamper(`{"a":1}`, func(rec map[string]any) error { return nil })
	if err != nil || out != `{"a":1}` {
		t.Fatalf("round trip: %q %v", out, err)
	}
}

func TestTkKillPathname(t *testing.T) {
	cases := []struct{ in, want string }{
		{"!abc", "/!abc"},                  // only characters up to 0x20 are trimmed
		{`file:\foo`, "/foo"},              // backslashes are separators in a file URL
		{"file://host", "/"},               // no path after the host
		{"file://host/x", "/x"},            // path after the host
		{"file:/foo", "/foo"},              // a rooted path
		{`https:\\host\p`, "/p"},           // backslashes are separators in a special scheme
		{"//host/p", "/p"},                 // scheme-relative
		{"https://host", "/"},              // an authority with no path
		{"http:/x", "/x"},                  // same scheme as the base: relative
		{"  /payments?x#y  ", "/payments"}, // trimmed, query and fragment dropped
	}
	for _, c := range cases {
		got, err := tkPathname(c.in)
		if err != nil || got != c.want {
			t.Errorf("tkPathname(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestTkKillAuthorityPathRejectsEmptyHost(t *testing.T) {
	if _, err := tkAuthorityPath("/x"); !errors.Is(err, tkErrInvURL) {
		t.Fatalf("got %v", err)
	}
	if p, err := tkAuthorityPath("host/x"); err != nil || p != "/x" {
		t.Fatalf("got %q %v", p, err)
	}
}
