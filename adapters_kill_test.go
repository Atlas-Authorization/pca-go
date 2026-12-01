package pca

import (
	"errors"
	"strings"
	"testing"
)

// l2eBad is a lone surrogate (WTF-8): the strict canonicalizer refuses it, so the recorder fails on it.
const l2eBad = "\xed\xa0\x80"

func l2eRec(t *testing.T) *ProvenanceRecorder {
	t.Helper()
	r, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "m", Kid: "k"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func l2eUser(text string) any { return map[string]any{"role": "user", "content": text} }

func l2eCount(r *ProvenanceRecorder, origin string) int {
	n := 0
	for _, rc := range r.Receipts() {
		if rc["origin"] == origin {
			n++
		}
	}
	return n
}

func l2eMapping(string, map[string]any) (string, string, bool) { return "github.read", "repo:x", true }

func l2eAgent(t *testing.T) *FacadeAgent {
	t.Helper()
	a, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAdapterKillRecordMessagesGuards(t *testing.T) {
	if err := AdapterRecordMessages(nil, []any{l2eUser("x")}); err != nil {
		t.Fatal(err)
	}
	r := l2eRec(t)
	msgs := []any{l2eUser("a"), l2eUser("b")}
	if err := AdapterRecordMessages(r, msgs); err != nil {
		t.Fatal(err)
	}
	if err := AdapterRecordMessages(r, "not a list"); err != nil {
		t.Fatal(err)
	}
	if err := AdapterRecordMessages(r, msgs); err != nil {
		t.Fatal(err)
	}
	if n := l2eCount(r, "principal"); n != 2 {
		t.Errorf("a non-list call must not reset the recorded count: %d principal receipts", n)
	}
}

func TestAdapterKillRecordMessagesContentAndErrors(t *testing.T) {
	r := l2eRec(t)
	obj := map[string]any{"role": "user", "content": map[string]any{"a": "b"}}
	if err := AdapterRecordMessages(r, []any{obj}); err != nil {
		t.Fatal(err)
	}
	rcs := r.Receipts()
	want, _ := HashCanonical(`{"a":"b"}`)
	if len(rcs) != 1 || rcs[0]["origin"] != "principal" || rcs[0]["content_digest"] != want {
		t.Errorf("object content must be recorded as its JSON text: %v", rcs)
	}
	if err := AdapterRecordMessages(l2eRec(t), []any{map[string]any{"role": "user", "content": struct{}{}}}); err == nil {
		t.Error("unserializable principal content must be an error")
	}
	if err := AdapterRecordMessages(l2eRec(t), []any{l2eUser(l2eBad)}); err == nil {
		t.Error("a principal segment the recorder refuses must be an error")
	}
	if err := AdapterRecordMessages(l2eRec(t), []any{map[string]any{"role": "tool", "content": l2eBad}}); err == nil {
		t.Error("a tool segment the recorder refuses must be an error")
	}
}

func TestAdapterKillRecordInput(t *testing.T) {
	r := l2eRec(t)
	if err := AdapterRecordInput(r, map[string]any{"messages": []any{l2eUser("m")}}); err != nil {
		t.Fatal(err)
	}
	if n := l2eCount(r, "principal"); n != 1 {
		t.Errorf("messages member: %d", n)
	}
	if err := AdapterRecordInput(l2eRec(t), map[string]any{"messages": []any{l2eUser(l2eBad)}}); err == nil {
		t.Error("messages member error must surface")
	}
	if err := AdapterRecordInput(l2eRec(t), map[string]any{"input": l2eBad}); err == nil {
		t.Error("string member error must surface")
	}
	if err := AdapterRecordInput(l2eRec(t), map[string]any{"prompt": []any{l2eUser(l2eBad)}}); err == nil {
		t.Error("list member error must surface")
	}
	r2 := l2eRec(t)
	if err := AdapterRecordInput(r2, map[string]any{"input": []any{l2eUser("a")}, "text": "b"}); err != nil {
		t.Fatal(err)
	}
	if n := l2eCount(r2, "principal"); n != 2 {
		t.Errorf("a list member then a string member: %d", n)
	}
}

func TestAdapterKillToolOutput(t *testing.T) {
	ag := &FacadeAgent{Provenance: l2eRec(t)}
	got, err := adapterToolOutput(ag, "t", &PcaCall{Encoded: "enc"}, nil)
	if err != nil || got != `{"pca":"enc"}` {
		t.Errorf("nil result sends the encoded PCActn: %q %v", got, err)
	}
	got, err = adapterToolOutput(ag, "t", &PcaCall{Encoded: "enc"}, map[string]any{"ok": true})
	if err != nil || got != `{"ok":true}` {
		t.Errorf("result is its JSON: %q %v", got, err)
	}
	if got, err = adapterToolOutput(ag, "t", &PcaCall{}, struct{}{}); err == nil || got != "" {
		t.Errorf("unserializable result: %q %v", got, err)
	}
	if got, err = adapterToolOutput(ag, l2eBad, &PcaCall{}, "x"); err == nil || got != "" {
		t.Errorf("recorder refusal: %q %v", got, err)
	}
	if n := l2eCount(ag.Provenance, "tool"); n != 2 {
		t.Errorf("the output re-enters the context: %d tool receipts", n)
	}
}

func TestAdapterKillRunRecoversPanic(t *testing.T) {
	_, err := adapterRun(func(any, *PcaCall) (any, error) { panic("boom") }, nil, nil)
	if err == nil || err.Error() != "boom" {
		t.Errorf("panic must become an error: %v", err)
	}
	res, err := adapterRun(func(any, *PcaCall) (any, error) { return "fine", nil }, nil, nil)
	if err != nil || res != "fine" {
		t.Errorf("normal run: %v %v", res, err)
	}
}

func TestAdapterKillAnthropicHandleToolUse(t *testing.T) {
	// a mapping that errors out of Act (no aud on a bare agent)
	bare := &FacadeAgent{Provenance: l2eRec(t)}
	res := AnthropicHandleToolUse(bare, map[string]any{"name": "t", "id": "i1"}, l2eMapping, nil)
	if res["is_error"] != true || !strings.Contains(res["content"].(string), "aud") || res["tool_use_id"] != "i1" {
		t.Errorf("bridge error: %v", res)
	}
	decline := func(string, map[string]any) (string, string, bool) { return "", "", false }
	res = AnthropicHandleToolUse(bare, map[string]any{"name": "t", "id": "i2"}, decline, nil)
	if res["is_error"] != true || res["content"] != `No proof-carrying authority is mapped for tool "t".` {
		t.Errorf("declined: %v", res)
	}
	ag := l2eAgent(t)
	res = AnthropicHandleToolUse(ag, map[string]any{"name": "t", "id": "i3"}, l2eMapping, map[string]AdapterToolHandler{})
	if res["is_error"] != true || res["content"] != `No handler registered for tool "t".` {
		t.Errorf("no handler: %v", res)
	}
	boom := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return nil, errors.New("boom") }}
	before := l2eCount(ag.Provenance, "tool")
	res = AnthropicHandleToolUse(ag, map[string]any{"name": "t", "id": "i4"}, l2eMapping, boom)
	if res["is_error"] != true || res["content"] != "boom" {
		t.Errorf("handler error: %v", res)
	}
	if n := l2eCount(ag.Provenance, "tool"); n != before+1 {
		t.Errorf("the tool's error text is recorded: %d -> %d", before, n)
	}
	ok := map[string]AdapterToolHandler{"t": func(any, *PcaCall) (any, error) { return map[string]any{"v": "1"}, nil }}
	res = AnthropicHandleToolUse(ag, map[string]any{"name": "t", "id": "i5"}, l2eMapping, ok)
	if _, has := res["is_error"]; has || res["content"] != `{"v":"1"}` || res["tool_use_id"] != "i5" || res["type"] != "tool_result" {
		t.Errorf("success: %v", res)
	}
	bad := map[string]AdapterToolHandler{l2eBad: func(any, *PcaCall) (any, error) { return "x", nil }}
	res = AnthropicHandleToolUse(ag, map[string]any{"name": l2eBad, "id": "i6"}, l2eMapping, bad)
	if res["is_error"] != true {
		t.Errorf("recording the output failed: %v", res)
	}
}

func TestAdapterKillExtractToolUses(t *testing.T) {
	got := AnthropicExtractToolUses([]any{map[string]any{"type": "text"}, "str", map[string]any{"type": "tool_use", "id": "1"},
		map[string]any{"type": "tool_use", "id": "2"}})
	if len(got) != 2 || got[0]["id"] != "1" || got[1]["id"] != "2" {
		t.Errorf("%v", got)
	}
}

func TestAdapterKillOpenAIDispatch(t *testing.T) {
	ag := l2eAgent(t)
	var seen any
	h := map[string]AdapterToolHandler{"t": func(a any, _ *PcaCall) (any, error) { seen = a; return "r", nil }}
	call := func(args any) map[string]any {
		fn := map[string]any{"name": "t"}
		if args != nil {
			fn["arguments"] = args
		}
		return map[string]any{"id": "c1", "function": fn}
	}
	if _, err := OpenAIDispatchToolCall(ag, call(`{"a":"b"}`), l2eMapping, h); err != nil {
		t.Fatal(err)
	}
	if m, _ := seen.(map[string]any); m["a"] != "b" {
		t.Errorf("arguments are parsed: %v", seen)
	}
	for _, in := range []any{nil, "   "} {
		if _, err := OpenAIDispatchToolCall(ag, call(in), l2eMapping, h); err != nil {
			t.Errorf("blank arguments %v: %v", in, err)
		}
		if m, _ := seen.(map[string]any); len(m) != 0 {
			t.Errorf("blank arguments are an empty object: %v", seen)
		}
	}
	if msg, err := OpenAIDispatchToolCall(ag, call(`{bad`), l2eMapping, h); err == nil || msg != nil {
		t.Errorf("malformed arguments: %v %v", msg, err)
	}
}
