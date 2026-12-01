package pca

import (
	"strings"
	"testing"
)

func TestN2zCliNumberMustBeANonNegativeFiniteNumber(t *testing.T) {
	for _, v := range []string{"abc", "", "NaN", "Inf", "+Inf", "-Inf", "-1", "-0.5"} {
		_, err := StoreParseCli([]string{"--rounds", v})
		if err == nil || err.Error() != "--rounds needs a non-negative number" {
			t.Fatalf("%q: got %v", v, err)
		}
	}
	if _, err := StoreParseCli([]string{"--rounds"}); err == nil || err.Error() != "--rounds needs a non-negative number" {
		t.Fatalf("missing value: %v", err)
	}
	a, err := StoreParseCli([]string{"--rounds", " 7 "})
	if err != nil || a.Conf.Rounds != 7 {
		t.Fatalf("a padded number is read: %+v %v", a, err)
	}
}

type n2zTearAdapter struct {
	killCliAdapter
	torn *int
}

func (a n2zTearAdapter) Teardown() error { *a.torn++; return nil }

func TestN2zCliTearsTheAdapterDown(t *testing.T) {
	torn := 0
	StoreRegisterAdapter("n2z-tear", func(map[string]string) (StoreAdapter, error) {
		return n2zTearAdapter{killCliAdapter: killCliAdapter{name: "n2z-tear"}, torn: &torn}, nil
	})
	var out, errOut strings.Builder
	if code := StoreCliMain([]string{"--adapter", "n2z-tear", "--tests", "burst"}, &out, &errOut); code != 2 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if torn != 1 {
		t.Fatalf("Teardown called %d times, want once", torn)
	}
}
