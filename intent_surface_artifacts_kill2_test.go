package pca

import (
	"strings"
	"testing"
)

func TestN3yIsaLabelsBounds(t *testing.T) {
	d := isaDigest()
	with := func(f func(l map[string]any)) string {
		l := isaLabels()
		f(l)
		return labelsWireReason(l)
	}
	field := func(class any) map[string]any {
		return map[string]any{"a": map[string]any{"class": class, "value_digest": d}}
	}
	if r := with(func(l map[string]any) { l["site"] = strings.Repeat("s", 256) }); r != "" {
		t.Errorf("a 256-byte site: %q", r)
	}
	if r := with(func(l map[string]any) { l["site"] = strings.Repeat("s", 257) }); r != "'labels.site' must be a non-empty string (<= 256 bytes)" {
		t.Errorf("a 257-byte site: %q", r)
	}
	const pathMsg = "label field paths must be non-empty strings (<= 256 bytes)"
	if r := with(func(l map[string]any) {
		l["fields"] = map[string]any{strings.Repeat("k", 256): map[string]any{"class": "pii", "value_digest": d}}
	}); r != "" {
		t.Errorf("a 256-byte path: %q", r)
	}
	for _, k := range []string{strings.Repeat("k", 257), ""} {
		if r := with(func(l map[string]any) { l["fields"] = map[string]any{k: map[string]any{"class": "pii", "value_digest": d}} }); r != pathMsg {
			t.Errorf("path %d bytes: %q", len(k), r)
		}
	}
	if r := with(func(l map[string]any) {
		l["fields"] = map[string]any{"a": map[string]any{"class": "pii", "value_digest": d, "extra": 1.0}}
	}); r != "label field 'a' must be exactly {class, value_digest}" {
		t.Errorf("an extra field member: %q", r)
	}
	if r := with(func(l map[string]any) { l["fields"] = map[string]any{"a": "x"} }); r != "label field 'a' must be exactly {class, value_digest}" {
		t.Errorf("a non-object field: %q", r)
	}
	const classMsg = "label field 'a': invalid data class"
	if r := with(func(l map[string]any) { l["fields"] = field(strings.Repeat("c", 128)) }); r != "" {
		t.Errorf("a 128-char class: %q", r)
	}
	for name, c := range map[string]any{"129 chars": strings.Repeat("c", 129), "not a string": 5.0, "upper case": "Bad"} {
		if r := with(func(l map[string]any) { l["fields"] = field(c) }); r != classMsg {
			t.Errorf("%s: %q", name, r)
		}
	}
}

func TestN3yIsaFactOracleBound(t *testing.T) {
	f := isaFact()
	f["oracle"] = strings.Repeat("o", 64)
	if r := factWireReason(f); r != "" {
		t.Errorf("a 64-byte oracle: %q", r)
	}
	f["oracle"] = strings.Repeat("o", 65)
	if r := factWireReason(f); r != "'fact.oracle' must be a non-empty string (<= 64 bytes)" {
		t.Errorf("a 65-byte oracle: %q", r)
	}
}

func TestN3yIsaSignAccReceiptPassesNormErrorThrough(t *testing.T) {
	body := map[string]any{"x": make(chan int)}
	_, want := normObj(body)
	if want == nil {
		t.Fatal("fixture: the body must not normalize")
	}
	_, err := SignAccReceipt(body, grantsKP("isa-acc"), nil)
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}
