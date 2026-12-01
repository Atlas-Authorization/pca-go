package pca

import (
	"errors"
	"testing"
)

func TestN6xSplitPemCertificatesNoneIsEmptyNotNil(t *testing.T) {
	if got := SplitPemCertificates("no certificate here"); got == nil || len(got) != 0 {
		t.Fatalf("got %#v", got)
	}
}

func TestN6xFetchVcekFromKdsFetchErrorIsReturned(t *testing.T) {
	boom := errors.New("net down")
	body, err := FetchVcekFromKds([]byte{1}, 0, KdsOptions{Fetch: func(string) (int, []byte, error) { return 200, []byte("der"), boom }})
	if err != boom || body != nil {
		t.Fatalf("got %q %v", body, err)
	}
}

func TestN6xCheckSevSnpPolicyNoReport(t *testing.T) {
	if got := CheckSevSnpPolicy(nil, SevSnpPolicy{}); got != "no report" {
		t.Fatalf("nil report: %q", got)
	}
	if got := CheckSevSnpPolicy(&SevSnpReport{}, SevSnpPolicy{}); got != "no report" {
		t.Fatalf("empty report: %q", got)
	}
}
