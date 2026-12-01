package pca

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// killCliAdapter is a registered adapter whose client behaves as the case needs.
type killCliAdapter struct {
	name    string
	consume func() (bool, error) // nil: the client has no consumeOnce
}

func (a killCliAdapter) Name() string { return a.name }

func (a killCliAdapter) Capabilities() StoreCapabilities { return StoreCapabilities{} }

func (a killCliAdapter) Open() (StoreClient, error) {
	if a.consume == nil {
		return killCliBareClient{}, nil
	}
	return killCliConsumeClient{f: a.consume}, nil
}

type killCliBareClient struct{}

func (killCliBareClient) Close() error { return nil }

type killCliConsumeClient struct{ f func() (bool, error) }

func (killCliConsumeClient) Close() error { return nil }

func (c killCliConsumeClient) ConsumeOnce(string, float64, float64) (bool, error) { return c.f() }

func killCliRegister(name string, consume func() (bool, error)) {
	StoreRegisterAdapter(name, func(map[string]string) (StoreAdapter, error) {
		return killCliAdapter{name: name, consume: consume}, nil
	})
}

func TestKillCliParseFlagValues(t *testing.T) {
	a, err := StoreParseCli([]string{"--clients", "3", "--duration", "1500", "--rounds", "4", "--revisit-keys", "7", "--processes", "4",
		"--kill-every", "250.5", "--budget", "99", "--values", "5", "--seed", "9"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Conf.Clients != 3 || a.Conf.DurationMs != 1500 || a.Conf.Rounds != 4 || a.Conf.RevisitKeys != 7 || a.Processes != 4 ||
		a.KillEveryMs != 250.5 || a.Conf.Budget != 99 || a.Conf.Values != 5 || a.Conf.Seed != 9 {
		t.Fatalf("parsed: %+v", a)
	}
}

func TestKillCliParseBoundaries(t *testing.T) {
	a, err := StoreParseCli([]string{"--rounds", "0", "--kill-every", "0", "--values", "1"})
	if err != nil || a.Conf.Rounds != 0 || a.KillEveryMs != 0 || a.Conf.Values != 1 {
		t.Fatalf("zero is a valid count, 1 a valid --values: %+v %v", a, err)
	}
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"--values", "0"}, "--values needs a positive integer"},
		{[]string{"--values", "1.5"}, "--values needs a positive integer"},
		{[]string{"--seed", "1.5"}, "--seed needs a non-negative integer"},
		{[]string{"--option", "=v"}, "--option needs k=v"},
		{[]string{"--tests", ","}, "--tests: unknown test(s) (none given)"},
		{[]string{"--tests", "nope,burst"}, "--tests: unknown test(s) nope"},
		{[]string{"--rounds", "-1"}, "--rounds needs a non-negative number"},
	} {
		_, err := StoreParseCli(c.argv)
		if err == nil || err.Error() != c.want {
			t.Fatalf("%v: got %v want %s", c.argv, err, c.want)
		}
	}
}

func TestKillCliParseOptionAndTests(t *testing.T) {
	a, err := StoreParseCli([]string{"--option", "k=", "--option", "a=b=c", "--adapter"})
	if err != nil || a.Options["k"] != "" || a.Options["a"] != "b=c" || len(a.Options) != 2 || a.Adapter != "" {
		t.Fatalf("options: %+v %v", a, err)
	}
	if len(StoreTests) < 2 {
		t.Fatal("StoreTests")
	}
	b, err := StoreParseCli([]string{"--tests", StoreTests[0], "--tests", StoreTests[1]})
	if err != nil || len(b.Conf.Tests) != 1 || b.Conf.Tests[0] != StoreTests[1] {
		t.Fatalf("a later --tests replaces the earlier one: %+v %v", b.Conf.Tests, err)
	}
}

func TestKillCliMainUsageErrors(t *testing.T) {
	var out, errOut strings.Builder
	if code := StoreCliMain([]string{"--bogus"}, &out, &errOut); code != 2 || errOut.String() != "unknown argument --bogus\n\n"+StoreCliUsage+"\n" {
		t.Fatalf("unknown argument: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := StoreCliMain([]string{}, &out, &errOut); code != 2 || errOut.String() != "--adapter is required\n\n"+StoreCliUsage+"\n" {
		t.Fatalf("no adapter: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := StoreCliMain([]string{"--adapter", "builtin:nope"}, &out, &errOut); code != 2 || !strings.HasPrefix(errOut.String(), "cannot load adapter: unknown built-in adapter 'nope' (known: ") {
		t.Fatalf("unknown adapter: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := StoreCliMain([]string{PcaStateWorkerFlag}, &out, &errOut); code != 1 || errOut.String() != "pca-state worker: bad arguments\n" {
		t.Fatalf("pca-state worker with no arguments: %d %q", code, errOut.String())
	}
}

func TestKillCliWorkerProcess(t *testing.T) {
	var out, errOut strings.Builder
	if code := StoreCliMain([]string{StoreWorkerFlag, "not json"}, &out, &errOut); code != 1 || errOut.String() != "store-conformance worker failed\n" {
		t.Fatalf("bad config: %d %q", code, errOut.String())
	}
	errOut.Reset()
	bad, _ := json.Marshal(StoreWorkerConfig{Adapter: "builtin:nope"})
	if code := StoreCliMain([]string{StoreWorkerFlag, string(bad)}, &out, &errOut); code != 1 || errOut.String() != "store-conformance worker failed\n" {
		t.Fatalf("failing worker: %d %q", code, errOut.String())
	}
	errOut.Reset()
	// a deadline in the past: the worker opens its client, runs no operation and exits cleanly
	good, _ := json.Marshal(StoreWorkerConfig{Adapter: "builtin:in-memory", Kind: "consume", Proc: "p0", File: filepath.Join(t.TempDir(), "h.jsonl"),
		Clients: 1, Namespace: "ns", WindowMs: 10, Spread: 1, Values: 2, RetentionMs: 1000, OpTimeoutMs: 1000})
	if code := StoreCliMain([]string{StoreWorkerFlag, string(good)}, &out, &errOut); code != 0 || errOut.String() != "" {
		t.Fatalf("worker: %d %q", code, errOut.String())
	}
}

func TestKillCliRunFailureExitsTwo(t *testing.T) {
	killCliRegister("killcli-bare", nil)
	var out, errOut strings.Builder
	code := StoreCliMain([]string{"--adapter", "killcli-bare", "--tests", "burst"}, &out, &errOut)
	if code != 2 || errOut.String() != "conformance run failed: killcli-bare: the client implements neither consumeOnce nor advance\n" {
		t.Fatalf("%d %q", code, errOut.String())
	}
}

func TestKillCliUnresolvedExitsThree(t *testing.T) {
	killCliRegister("killcli-allfail", func() (bool, error) { return false, errors.New("boom") })
	var out, errOut strings.Builder
	args := []string{"--adapter", "killcli-allfail", "--tests", "burst", "--clients", "2", "--rounds", "1"}
	if code := StoreCliMain(args, &out, &errOut); code != 3 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
	if !strings.HasPrefix(out.String(), "pca-store-conformance: killcli-allfail -> UNRESOLVED\n") {
		t.Fatalf("text report: %q", out.String())
	}
	out.Reset()
	if code := StoreCliMain(append(args, "--json"), &out, &errOut); code != 3 {
		t.Fatalf("json exit %d", code)
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(out.String()), &rep); err != nil || rep["status"] != "unresolved" {
		t.Fatalf("json report: %v %q", err, out.String())
	}
}

func TestKillCliViolationReportsCounterexample(t *testing.T) {
	killCliRegister("killcli-acceptall", func() (bool, error) { return true, nil })
	var out, errOut strings.Builder
	code := StoreCliMain([]string{"--adapter", "killcli-acceptall", "--tests", "burst", "--clients", "2", "--rounds", "1"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "-> FAIL\n") || !strings.Contains(out.String(), "\n      key ") {
		t.Fatalf("report: %q", out.String())
	}
}
