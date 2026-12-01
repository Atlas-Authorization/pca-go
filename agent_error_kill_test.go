package pca

import "testing"

func TestP1xPcaAgentErrorMessageCarriesTheStatusOnlyWhenSet(t *testing.T) {
	if got := (&PcaAgentError{Code: PcaAgentNetwork, Msg: "boom"}).Error(); got != "boom" {
		t.Fatalf("no status: %q", got)
	}
	if got := (&PcaAgentError{Code: PcaAgentBadResponse, Msg: "bad", HTTPStatus: 502}).Error(); got != "bad (502)" {
		t.Fatalf("status 502: %q", got)
	}
	if got := (&PcaAgentError{Msg: "x", HTTPStatus: 1}).Error(); got != "x (1)" {
		t.Fatalf("status 1: %q", got)
	}
}
