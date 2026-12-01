package pca

import (
	"fmt"
	"strings"
	"testing"
)

func p1xAnchorWhat(t *testing.T, what any) (*AllowlistAnchorLog, map[string]any, error) {
	t.Helper()
	log := CreateAllowlistAnchorLog("inst", "p")
	ev, err := AnchorAllowlistHead(log, what, AnchorSignOptions{Guardian: l2gEd(t), NowMs: 1000})
	return log, ev, err
}

func TestP1xAnchorEntryOfWhatForms(t *testing.T) {
	d := strings.Repeat("A", 43)
	want := AnchorEntry{Issuer: "iss", Version: 3, Digest: d}
	for name, what := range map[string]any{
		"value":   want,
		"pointer": &want,
		"result":  AllowlistResult{OK: true, Issuer: "iss", Version: 3, Digest: d, Alg: "ed25519", Code: "c"},
	} {
		log, ev, err := p1xAnchorWhat(t, what)
		if err != nil || ev == nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if es := log.Entries(); len(es) != 1 || es[0] != want {
			t.Errorf("%s: anchored %+v", name, es)
		}
	}
	var nilPtr *AnchorEntry
	for name, what := range map[string]any{
		"nil pointer":     nilPtr,
		"failed result":   AllowlistResult{OK: false, Issuer: "iss", Version: 3, Digest: d},
		"unsupported":     "iss",
		"unsupported int": 5,
	} {
		log, ev, err := p1xAnchorWhat(t, what)
		if err == nil || ev != nil || !strings.Contains(err.Error(), "malformed entry") || len(log.Entries()) != 0 {
			t.Errorf("%s: %v %v", name, ev, err)
		}
	}
}

func TestP1xAnchorEntryBounds(t *testing.T) {
	d := strings.Repeat("A", 43)
	for name, e := range map[string]AnchorEntry{
		"one-char issuer":    {Issuer: "i", Version: 1, Digest: d},
		"200-char issuer":    {Issuer: strings.Repeat("i", 200), Version: 1, Digest: d},
		"highest version":    {Issuer: "iss", Version: maxSafeInt, Digest: d},
		"two-char version":   {Issuer: "iss", Version: 2, Digest: d},
		"hyphen/underscore":  {Issuer: "iss", Version: 1, Digest: strings.Repeat("-_", 21) + "a"},
		"digit-only digest":  {Issuer: "iss", Version: 1, Digest: strings.Repeat("0", 43)},
		"lower-case digest":  {Issuer: "iss", Version: 1, Digest: strings.Repeat("z", 43)},
		"upper-case digest":  {Issuer: "iss", Version: 1, Digest: strings.Repeat("Z", 43)},
		"issuer with spaces": {Issuer: "an issuer", Version: 1, Digest: d},
	} {
		for form, what := range map[string]any{"entry": e, "result": AllowlistResult{OK: true, Issuer: e.Issuer, Version: e.Version, Digest: e.Digest}} {
			if _, ev, err := p1xAnchorWhat(t, what); err != nil || ev == nil {
				t.Errorf("%s as %s must anchor: %v", name, form, err)
			}
		}
	}
	for name, e := range map[string]AnchorEntry{
		"empty issuer":     {Issuer: "", Version: 1, Digest: d},
		"201-char issuer":  {Issuer: strings.Repeat("i", 201), Version: 1, Digest: d},
		"version zero":     {Issuer: "iss", Version: 0, Digest: d},
		"negative version": {Issuer: "iss", Version: -1, Digest: d},
		"unsafe version":   {Issuer: "iss", Version: int64(maxSafeInt) + 1, Digest: d},
		"short digest":     {Issuer: "iss", Version: 1, Digest: strings.Repeat("A", 42)},
		"long digest":      {Issuer: "iss", Version: 1, Digest: strings.Repeat("A", 44)},
		"padded digest":    {Issuer: "iss", Version: 1, Digest: strings.Repeat("A", 42) + "="},
		"empty digest":     {Issuer: "iss", Version: 1, Digest: ""},
	} {
		for form, what := range map[string]any{"entry": e, "result": AllowlistResult{OK: true, Issuer: e.Issuer, Version: e.Version, Digest: e.Digest}} {
			log, ev, err := p1xAnchorWhat(t, what)
			if err == nil || ev != nil || !strings.Contains(err.Error(), "malformed entry") || len(log.Entries()) != 0 {
				t.Errorf("%s as %s must be refused: %v %v", name, form, ev, err)
			}
		}
	}
}

func TestP1xAnchorHeadSigningFailures(t *testing.T) {
	d := strings.Repeat("A", 43)
	entry := AnchorEntry{Issuer: "iss", Version: 1, Digest: d}
	bad := AnchorSignOptions{Guardian: l2gEd(t), NowMs: 1000, Suite: &SuiteOpts{Alg: "no-such-suite"}}
	log := CreateAllowlistAnchorLog("inst", "p")
	if sth, err := log.signHead(bad); err == nil || sth != nil || log.Latest() != nil {
		t.Fatalf("a head that cannot be signed is an error and is not recorded: %v %v", sth, err)
	}
	if ev, err := AnchorAllowlistHead(log, entry, bad); err == nil || ev != nil {
		t.Fatalf("anchoring with a failing signature is an error: %v %v", ev, err)
	}
	if log.Latest() != nil || len(log.Entries()) != 1 {
		t.Fatalf("setup: head %v, %d entries", log.Latest(), len(log.Entries()))
	}
	// re-anchoring the same entry with a signature that still fails is still an error, not a silent success
	if ev, err := AnchorAllowlistHead(log, entry, bad); err == nil || ev != nil {
		t.Fatalf("a missing head that cannot be signed: %v %v", ev, err)
	}
	// with a working key the missing head is signed and the evidence is returned
	ev, err := AnchorAllowlistHead(log, entry, AnchorSignOptions{Guardian: l2gEd(t), NowMs: 1000})
	if err != nil || ev == nil || ev["head"] == nil || log.Latest() == nil {
		t.Fatalf("%v %v", ev, err)
	}
	// once a head exists, re-anchoring the identical entry does not re-sign it
	if _, err := AnchorAllowlistHead(log, entry, AnchorSignOptions{Guardian: l2gEd(t), NowMs: 2000}); err != nil {
		t.Fatal(err)
	}
	if ts := fmt.Sprint(log.Latest()["timestamp"]); ts != "1000" {
		t.Fatalf("the existing head is kept: timestamp %s", ts)
	}
}

func TestP1xAnchorEvidenceForOutOfRange(t *testing.T) {
	log, _, err := p1xAnchorWhat(t, AnchorEntry{Issuer: "iss", Version: 1, Digest: strings.Repeat("A", 43)})
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := EvidenceFor(log, 5, nil); err == nil || ev != nil {
		t.Fatalf("an index past the log has no evidence: %v %v", ev, err)
	}
	if ev, err := EvidenceFor(log, 0, nil); err != nil || ev == nil {
		t.Fatalf("%v %v", ev, err)
	}
}
