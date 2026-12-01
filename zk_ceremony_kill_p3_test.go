package pca

import (
	"strings"
	"testing"
)

func p3xTranscript(vkID string) map[string]any {
	h := func(c string) string { return strings.Repeat(c, 64) }
	return map[string]any{
		"version": jsNumber(1), "circuit": "c", "curve": "bn128",
		"r1csSha256": h("6"), "ptauSha256": h("7"), "initZkeySha256": h("1"),
		"contributions": []any{
			map[string]any{"index": jsNumber(0), "name": "a", "prevZkeySha256": h("1"), "zkeySha256": h("2")},
			map[string]any{"index": jsNumber(1), "name": "b", "prevZkeySha256": h("2"), "zkeySha256": h("3")},
		},
		"beacon":          map[string]any{"hashHex": h("5"), "iterationsExp": jsNumber(10), "prevZkeySha256": h("3"), "zkeySha256": h("4")},
		"finalZkeySha256": h("4"),
		"vkId":            vkID,
	}
}

func TestP3xVkIDAndTranscriptDigestRefuseNonCanonicalInput(t *testing.T) {
	if id, err := VkID(make(chan int)); err == nil || id != "" {
		t.Fatalf("VkID: %q %v", id, err)
	}
	if d, err := TranscriptSha256(make(chan int)); err == nil || d != "" {
		t.Fatalf("TranscriptSha256: %q %v", d, err)
	}
}

func TestP3xCheckTranscriptVkIDShape(t *testing.T) {
	good := "vk_" + strings.Repeat("a", 64)
	if got := CheckTranscript(p3xTranscript(good), map[string]any{}); got != "" {
		t.Fatalf("control: %q", got)
	}
	if got := CheckTranscript(p3xTranscript("vk_g"+strings.Repeat("a", 63)), map[string]any{}); got != "no verifying-key id" {
		t.Fatalf("non-hex first digit: %q", got)
	}
}

func TestP3xCeremonyOfFalsyVkeyIsSingleParty(t *testing.T) {
	vkey := map[string]any{"k": jsNumber(1)}
	id, err := VkID(vkey)
	if err != nil {
		t.Fatal(err)
	}
	tr := p3xTranscript(id)
	sum, err := TranscriptSha256(tr)
	if err != nil {
		t.Fatal(err)
	}
	if k := CeremonyOf(vkey, map[string]any{"transcript": tr, "sha256": sum}); k != CeremonyMultiParty {
		t.Fatalf("control: %s", k)
	}
	nid, err := VkID(nil)
	if err != nil {
		t.Fatal(err)
	}
	ntr := p3xTranscript(nid)
	nsum, err := TranscriptSha256(ntr)
	if err != nil {
		t.Fatal(err)
	}
	if k := CeremonyOf(nil, map[string]any{"transcript": ntr, "sha256": nsum}); k != CeremonySingleParty {
		t.Fatalf("nil vkey: %s", k)
	}
	if k := CeremonyOf(vkey, nil); k != CeremonySingleParty {
		t.Fatalf("nil evidence: %s", k)
	}
}
