package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestP3xIsaLabelsEveryReason(t *testing.T) {
	d := isaDigest()
	if r := labelsWireReason("x"); r != "label receipt must be an object" {
		t.Errorf("non-object: %q", r)
	}
	with := func(f func(l map[string]any)) string {
		l := isaLabels()
		f(l)
		return labelsWireReason(l)
	}
	cases := []struct {
		name string
		mut  func(l map[string]any)
		want string
	}{
		{"empty site", func(l map[string]any) { l["site"] = "" }, "'labels.site' must be a non-empty string (<= 256 bytes)"},
		{"bad session", func(l map[string]any) { l["session"] = "x" }, "'labels.session' must be canonical base64url (32 bytes)"},
		{"bad response digest", func(l map[string]any) { l["response_digest"] = "x" }, "'labels.response_digest' must be canonical base64url (32 bytes)"},
		{"fields not an object", func(l map[string]any) { l["fields"] = "x" }, "'labels.fields' must be an object"},
		{"no fields", func(l map[string]any) { l["fields"] = map[string]any{} }, fmt.Sprintf("'labels.fields' must hold 1..%d fields", maxLabelFields)},
		{"bad value digest", func(l map[string]any) {
			l["fields"] = map[string]any{"a": map[string]any{"class": "pii", "value_digest": "x"}}
		}, "label field 'a': value_digest must be canonical base64url (32 bytes)"},
		{"sig not a string", func(l map[string]any) { l["sig"] = 5.0 }, "'labels.sig' must be a string"},
		{"empty kid", func(l map[string]any) { l["kid"] = "" }, "'labels.kid' must be a non-empty string (<= 64 bytes)"},
	}
	for _, c := range cases {
		if r := with(c.mut); r != c.want {
			t.Errorf("%s: %q, want %q", c.name, r, c.want)
		}
	}
	many := map[string]any{}
	for i := 0; i < maxLabelFields+1; i++ {
		many[fmt.Sprintf("f%d", i)] = map[string]any{"class": "pii", "value_digest": d}
	}
	if r := with(func(l map[string]any) { l["fields"] = many }); r != fmt.Sprintf("'labels.fields' must hold 1..%d fields", maxLabelFields) {
		t.Errorf("too many fields: %q", r)
	}
	delete(many, "f0")
	if r := with(func(l map[string]any) { l["fields"] = many }); r != "" {
		t.Errorf("exactly the maximum number of fields: %q", r)
	}
}

func TestP3xIsaFactEveryReason(t *testing.T) {
	with := func(f func(m map[string]any)) string {
		m := isaFact()
		f(m)
		return factWireReason(m)
	}
	const kindMsg = `fact must be {v: 1, kind: "pca-fact"}`
	cases := []struct {
		name string
		mut  func(m map[string]any)
		want string
	}{
		{"version only", func(m map[string]any) { m["v"] = 2.0 }, kindMsg},
		{"kind only", func(m map[string]any) { m["kind"] = "pca-labels" }, kindMsg},
		{"name not a string", func(m map[string]any) { m["name"] = 5.0 }, "'fact.name' must match ^[a-z][a-z0-9_]{0,63}$"},
		{"value of another type", func(m map[string]any) { m["value"] = true }, "'fact.value' must be a safe integer or a non-empty string (<= 256 bytes)"},
		{"sig not a string", func(m map[string]any) { m["sig"] = 5.0 }, "'fact.sig' must be a string"},
		{"empty subject", func(m map[string]any) { m["subject"] = "" }, "'fact.subject' must be a non-empty string (<= 256 bytes)"},
	}
	for _, c := range cases {
		if r := with(c.mut); r != c.want {
			t.Errorf("%s: %q, want %q", c.name, r, c.want)
		}
	}
	if r := with(func(m map[string]any) { m["value"] = "ok" }); r != "" {
		t.Errorf("a string value: %q", r)
	}
}

func TestP3xIsaSignersRefuseMissingPieces(t *testing.T) {
	if _, err := SignSequencerKeySet(map[string]any{}, nil, nil); err == nil || err.Error() != "signSequencerKeySet: a key is required" {
		t.Errorf("no key: %v", err)
	}
	if _, err := SignAccReceipt(map[string]any{}, grantsKP("p3x-acc"), nil); err == nil || err.Error() != "signAccReceipt: receipt.ledger must be {index, head}" {
		t.Errorf("no ledger: %v", err)
	}
}

func TestP3xIsaCoreDigestOmitsAbsentMembers(t *testing.T) {
	r := map[string]any{"v": 1.0, "kind": "pca-acc-receipt", "seq": 3.0, "sig": "dropped"}
	got, err := AccReceiptCoreDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	want, err := HashCanonical(map[string]any{
		"d": AccReceiptCoreDomain,
		"r": map[string]any{"v": 1.0, "kind": "pca-acc-receipt", "seq": 3.0},
	})
	if err != nil || got != want {
		t.Errorf("core digest %q want %q (%v)", got, want, err)
	}
}

func TestP3xIsaVerifyLabelsSkipsOtherKeys(t *testing.T) {
	kp := grantsKP("p3x-labels")
	d := isaDigest()
	rec, err := SignLabels(map[string]any{
		"site":            "s",
		"session":         d,
		"response_digest": d,
		"fields":          map[string]any{"a": map[string]any{"class": "pii", "value_digest": d}},
		"issued_at":       0.0,
		"kid":             "k",
	}, kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []any{
		"junk",
		map[string]any{"site": "other", "kid": "k", "pk": "zzz"},
		map[string]any{"site": "s", "kid": "other", "pk": "zzz"},
		map[string]any{"site": "s", "kid": "k", "pk": kp.Public},
	}
	if r := VerifyLabels(rec, keys); r != "" {
		t.Errorf("the matching key later in the list: %q", r)
	}
	bad := map[string]any{}
	for k, v := range rec {
		bad[k] = v
	}
	bad["pq_pk"] = "x"
	if r := VerifyLabels(bad, keys); r == "" || !strings.HasPrefix(r, "signature suite: ") {
		t.Errorf("a suite violation: %q", r)
	}
}

func TestP3xIsaDecideReadPurposeOnUncovered(t *testing.T) {
	fields := []any{map[string]any{"path": "a", "class": "pii"}}
	cov := map[string]any{"p": []any{}}
	if r := DecideReadPurpose(fields, "p", cov, ""); r["outcome"] != "question" {
		t.Errorf("default: %v", r)
	}
	if r := DecideReadPurpose(fields, "p", cov, "deny"); r["outcome"] != "deny" {
		t.Errorf("deny: %v", r)
	}
	if r := DecideReadPurpose(fields, "p", cov, "question"); r["outcome"] != "question" {
		t.Errorf("question: %v", r)
	}
}
