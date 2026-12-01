package pca

import (
	"errors"
	"strings"
	"testing"
)

func n7yCall(name string, args any) map[string]any {
	fn := map[string]any{"name": name}
	if args != nil {
		fn["arguments"] = args
	}
	return map[string]any{"id": "c1", "function": fn}
}

// Every failure of a dispatched tool call is an error, and no tool message comes back with it.
func TestN7yOpenAIDispatchFailures(t *testing.T) {
	ag := l2eAgent(t)
	ok := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return "fine", nil }}
	for _, c := range []struct {
		name     string
		call     map[string]any
		mapping  AdapterToolMapping
		handlers map[string]AdapterToolHandler
		want     string
	}{
		{"arguments not an object", n7yCall("t", `[1]`), l2eMapping, ok, "tool_call arguments must be a JSON object"},
		{"arguments a bare number", n7yCall("t", `5`), l2eMapping, ok, "tool_call arguments must be a JSON object"},
		{"declined by the mapping", n7yCall("t", `{}`), func(string, map[string]any) (string, string, bool) { return "", "", false }, ok,
			`no PCActn for unmapped tool "t"`},
		{"arguments that cannot be proven", n7yCall("t", `{"a":"\ud800"}`), l2eMapping, ok, ""},
		{"handler error", n7yCall("t", `{}`), l2eMapping,
			map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return nil, errors.New("handler boom") }}, "handler boom"},
		{"unserializable result", n7yCall("t", `{}`), l2eMapping,
			map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return struct{}{}, nil }}, ""},
	} {
		msg, err := OpenAIDispatchToolCall(ag, c.call, c.mapping, c.handlers)
		if err == nil || msg != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v %v", c.name, msg, err)
		}
	}
}

// The handler's result is the tool message content; without a handler the encoded PCActn is.
func TestN7yOpenAIDispatchContent(t *testing.T) {
	ag := l2eAgent(t)
	h := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return "RESULT-XYZ", nil }}
	msg, err := OpenAIDispatchToolCall(ag, n7yCall("t", `{}`), l2eMapping, h)
	if err != nil || msg["role"] != "tool" || msg["tool_call_id"] != "c1" || msg["content"] != `"RESULT-XYZ"` {
		t.Fatalf("with a handler: %v %v", msg, err)
	}
	msg, err = OpenAIDispatchToolCall(ag, n7yCall("t", `{}`), l2eMapping, map[string]AdapterToolHandler{})
	if err != nil || !strings.HasPrefix(msg["content"].(string), `{"pca":"`) {
		t.Fatalf("without a handler: %v %v", msg, err)
	}
}

func TestN7yAdapterJsStringBooleans(t *testing.T) {
	if adapterJsString(true) != "true" || adapterJsString(false) != "false" {
		t.Fatalf("true %q false %q", adapterJsString(true), adapterJsString(false))
	}
}

func TestN7yAdapterRoleDefaultsToEmpty(t *testing.T) {
	for _, m := range []any{map[string]any{}, 5.0, map[string]any{"role": 1.0, "type": 2.0}} {
		if got := adapterRole(m); got != "" {
			t.Errorf("%v: got %q", m, got)
		}
	}
	if got := adapterRole(map[string]any{"role": 1.0, "type": "tool"}); got != "tool" {
		t.Errorf("a non-string role falls through to the type: %q", got)
	}
}

func TestN7yAdapterRecordPrincipalNilRecorder(t *testing.T) {
	if err := AdapterRecordPrincipal(nil, "x"); err != nil {
		t.Fatal(err)
	}
	r := l2eRec(t)
	if err := AdapterRecordPrincipal(r, "x"); err != nil || l2eCount(r, "principal") != 1 {
		t.Fatalf("%v %d", err, l2eCount(r, "principal"))
	}
}
