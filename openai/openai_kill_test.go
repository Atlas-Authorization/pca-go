package pcaopenai

import (
	"strings"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

func TestKillToolMessagesErrors(t *testing.T) {
	agent := &pca.FacadeAgent{}
	if out, err := ToolMessages(agent, make(chan int), nil, nil); err == nil || out != nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("an unmarshalable message must be refused: %v %v", out, err)
	}
	msg := map[string]any{"tool_calls": []any{"not-an-object"}}
	if out, err := ToolMessages(agent, msg, nil, nil); err == nil || out != nil || err.Error() != "pcaopenai: a tool call is not an object" {
		t.Fatalf("a non-object tool call must be refused: %v %v", out, err)
	}
}

func TestKillRecordMessagesMarshalError(t *testing.T) {
	err := RecordMessages(&pca.FacadeAgent{}, make(chan int))
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("an unmarshalable conversation must be refused: %v", err)
	}
}
