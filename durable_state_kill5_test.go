package pca

import (
	"os"
	"strings"
	"testing"
)

func k16xDurableCode(err error) DurableStateErrorCode {
	if de, ok := err.(*DurableStateError); ok {
		return de.Code
	}
	return ""
}

func TestK16xDsJSEscapesEveryControl(t *testing.T) {
	if got, want := dsJS("\b\f\n\r\t\x01\"\\é"), `"\b\f\n\r\t\u0001\"\\é"`; got != want {
		t.Errorf("%s want %s", got, want)
	}
}

func TestK16xDsCmp16OrdersPrefixes(t *testing.T) {
	if dsCmp16("a", "ab") >= 0 || dsCmp16("ab", "a") <= 0 || dsCmp16("a", "a") != 0 || dsCmp16("b", "ab") <= 0 || dsCmp16("ab", "b") >= 0 {
		t.Error("code unit order, a shorter prefix first")
	}
}

func TestK16xDsJsNumSwitchesToExponentAtTwoToTheTwentyOne(t *testing.T) {
	for in, want := range map[float64]string{1e21: "1e+21", 1e20: "100000000000000000000", 1.5: "1.5", 12: "12"} {
		if got := dsJsNum(in); got != want {
			t.Errorf("%v: %q want %q", in, got, want)
		}
	}
}

func TestK16xDsFenceEntryNames(t *testing.T) {
	if g, ok := dsFenceEntry("state.fence.12-ab"); !ok || g != 12 {
		t.Errorf("a well formed name: %v %v", g, ok)
	}
	for _, bad := range []string{"state.fence.12", "state.fence.x-ab", "state.fence.12-", "state.fence.12-zz", "state.fence.-ab", "other.12-ab"} {
		if _, ok := dsFenceEntry(bad); ok {
			t.Errorf("%q is not a fence file name", bad)
		}
	}
}

func TestK16xMemoryKvRefusesAnUnserialisableValue(t *testing.T) {
	if s, err := dsMemEncode(make(chan int)); s != "" || k16xDurableCode(err) != DurableInvalid || !strings.Contains(err.Error(), "value is not JSON-serialisable") {
		t.Errorf("%q %v", s, err)
	}
	m := CreateMemoryDurableKv()
	if err := m.Set("k", make(chan int)); k16xDurableCode(err) != DurableInvalid {
		t.Errorf("Set: %v", err)
	}
	v, ok, err := m.Update("k", func(any, bool) (any, bool) { return make(chan int), true })
	if v != nil || ok || k16xDurableCode(err) != DurableInvalid {
		t.Errorf("Update: %v %v %v", v, ok, err)
	}
	if keys, _ := m.Keys(); len(keys) != 0 {
		t.Errorf("nothing was stored: %v", keys)
	}
}

type k16xChanKv struct{ wrote bool }

func (*k16xChanKv) Get(string) (any, bool, error) { return nil, false, nil }
func (*k16xChanKv) Set(string, any) error         { return nil }
func (*k16xChanKv) Keys() ([]string, error)       { return nil, nil }
func (k *k16xChanKv) Update(_ string, fn func(any, bool) (any, bool)) (any, bool, error) {
	_, k.wrote = fn(make(chan int), true)
	return nil, false, nil
}

func TestK16xAtomicKvReportsAPreviousValueThatIsNotJSON(t *testing.T) {
	kv := &k16xChanKv{}
	called := false
	err := NewDurableAtomicKV(kv).Update("k", func([]byte) []byte { called = true; return []byte("1") })
	if err == nil {
		t.Error("a previous value that cannot be marshalled is an error")
	}
	if kv.wrote || called {
		t.Errorf("nothing is written and fn is not called: wrote=%v called=%v", kv.wrote, called)
	}
}

func TestK16xHolderAliveHereJudgesByNamespace(t *testing.T) {
	pid := float64(os.Getpid())
	if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: pid, hasNs: true, ns: "pid:[999999999]"}) {
		t.Error("a holder in another pid namespace is not judged alive here")
	}
	ns := dsMyNs()
	if ns == "" {
		t.Skip("no /proc/self/ns/pid on this platform")
	}
	if !dsHolderAliveHere(&dsLockBody{hasPid: true, pid: pid, hasNs: true, ns: ns}) {
		t.Error("this process, named in its own namespace, is alive")
	}
}

func TestK16xHolderAliveHereNoticesAReusedPid(t *testing.T) {
	pid := float64(os.Getpid())
	cur := dsProcStart(pid)
	if cur == "" {
		t.Skip("no /proc/<pid>/stat on this platform")
	}
	b := &dsLockBody{hasPid: true, pid: pid, hasHost: true, host: dsHostname(), start: cur}
	if !dsHolderAliveHere(b) {
		t.Error("the recorded start time matches")
	}
	b.start = cur + "x"
	if dsHolderAliveHere(b) {
		t.Error("a different start time means the pid was reused")
	}
}
