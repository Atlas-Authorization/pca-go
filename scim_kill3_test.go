package pca

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestM4xScimPathlessPatchSurfacesABadMemberValue(t *testing.T) {
	proj := map[string]any{"active": true}
	err := scimApplyPatchOp(proj, scimPatchOp{op: "replace", value: map[string]any{"active": "yes"}})
	var se *ScimError
	if !errors.As(err, &se) || se.ScimType != "invalidValue" || !strings.Contains(se.Detail, "`active` must be a boolean") {
		t.Fatalf("%v", err)
	}
	if proj["active"] != true {
		t.Fatalf("a refused member changes nothing: %v", proj)
	}
}

func TestM4xScimOrderedJSONWritesEachMemberOnce(t *testing.T) {
	got, err := orderedJSON(map[string]any{"a": 1.0, "b": 2.0, "c": 3.0}, []string{"b", "zzz"})
	if err != nil || got != `{"b":2,"a":1,"c":3}` {
		t.Fatalf("%q %v", got, err)
	}
}

func TestM4xScimOrderedJSONSurfacesAnUnserialisableMember(t *testing.T) {
	if got, err := orderedJSON(map[string]any{"a": make(chan int)}, nil); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := orderedJSON([]any{map[string]any{"a": make(chan int)}}, nil); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

type m4xScimDownClient struct{}

func (m4xScimDownClient) Do(*http.Request) (*http.Response, error) { return nil, errors.New("directory down") }

func TestM4xScimPushProvisionSurfacesATransportError(t *testing.T) {
	res, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: "http://x.test/Agents", Client: m4xScimDownClient{}})
	if err == nil || err.Error() != "directory down" || res.OK || res.Status != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}
