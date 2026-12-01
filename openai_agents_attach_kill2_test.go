package pca

import "testing"

func TestP1xOAAttachPCAWrapsOnlyTheFormsTheToolHas(t *testing.T) {
	a := oaKillAgent(t)
	execOnly := &OATool{Name: "refund", Execute: func(any, any) (any, error) { return "ok", nil }}
	w, err := OAAttachPCA(a, "refund", oaKillRes, execOnly, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if w.OnInvokeTool != nil || w.Execute == nil {
		t.Fatalf("an Execute-only tool stays Execute-only: invoke=%t execute=%t", w.OnInvokeTool != nil, w.Execute != nil)
	}
	invokeOnly := &OATool{Name: "refund", OnInvokeTool: func(any, any) (any, error) { return "ok", nil }}
	w, err = OAAttachPCA(a, "refund", oaKillRes, invokeOnly, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if w.Execute != nil || w.OnInvokeTool == nil {
		t.Fatalf("an OnInvokeTool-only tool stays so: invoke=%t execute=%t", w.OnInvokeTool != nil, w.Execute != nil)
	}
}
