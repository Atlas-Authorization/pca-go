package pcaanthropic

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"

	pca "github.com/Atlas-Authorization/pca-go"
)

func TestToJSONValueRefusesUnencodable(t *testing.T) {
	v, err := toJSONValue(make(chan int))
	if err == nil || v != nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("an unencodable value is an error: %v %v", v, err)
	}
}

func TestToolResultMessageReportsUnencodableContent(t *testing.T) {
	msg := &anthropic.Message{Content: []anthropic.ContentBlockUnion{{Type: "tool_use", ID: "x", Name: "n", Input: json.RawMessage(`{`)}}}
	p, ok, err := ToolResultMessage(&pca.FacadeAgent{}, msg, nil, nil)
	if err == nil || ok || len(p.Content) != 0 || !strings.Contains(err.Error(), "error calling MarshalJSON") {
		t.Fatalf("content that cannot be encoded is an error, not an empty result: %v %v %v", p, ok, err)
	}
}

func TestRecordMessagesReportsUnencodableMessages(t *testing.T) {
	msgs := []anthropic.MessageParam{anthropic.NewAssistantMessage(anthropic.NewToolUseBlock("id", make(chan int), "n"))}
	if err := RecordMessages(&pca.FacadeAgent{}, msgs); err == nil {
		t.Fatal("messages that cannot be encoded are an error")
	}
}
