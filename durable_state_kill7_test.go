//go:build unix

package pca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestP3xDsIsHex64ChecksTheFirstCharacter(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	if !dsIsHex64(good) {
		t.Fatal("valid hex rejected")
	}
	if dsIsHex64("g" + good[1:]) {
		t.Fatal("a bad first character was accepted")
	}
}

func TestP3xDsSafeIntOfANonNumberIsAllZero(t *testing.T) {
	n, nz, ok := dsSafeInt("5")
	if n != 0 || nz || ok {
		t.Fatalf("(%d, %v, %v)", n, nz, ok)
	}
}

func TestP3xDsLockNameGenOfARefusedNameIsZero(t *testing.T) {
	for _, name := range []string{"state.lock.1x", "state.lock.", "state.fence.1", "1"} {
		if g, ok := dsLockNameGen(name); g != 0 || ok {
			t.Fatalf("%q: (%d, %v)", name, g, ok)
		}
	}
}

func TestP3xDsFenceEntryNeedsThePrefix(t *testing.T) {
	if f, ok := dsFenceEntry("12-ab"); ok || f != 0 {
		t.Fatalf("a name without the prefix: (%v, %v)", f, ok)
	}
	if f, ok := dsFenceEntry("state.fence.7-0a"); !ok || f != 7 {
		t.Fatalf("(%v, %v)", f, ok)
	}
}

func TestP3xDsProcStartParsesFieldTwentyTwo(t *testing.T) {
	old := dsReadProcFile
	defer func() { dsReadProcFile = old }()
	var path string
	var content string
	var rerr error
	dsReadProcFile = func(p string) ([]byte, error) {
		path = p
		return []byte(content), rerr
	}
	fields := func(n int) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString("f")
			sb.WriteString(string(rune('a' + i)))
		}
		return sb.String()
	}
	// field 3 is the first token after ") ", so field 22 is the 20th
	content = "123 (x y) " + fields(20)
	if got := dsProcStart(42); got != "ft" {
		t.Fatalf("start %q", got)
	}
	if path != "/proc/42/stat" {
		t.Fatalf("path %q", path)
	}
	content = "123 (x y) " + fields(19)
	if got := dsProcStart(42); got != "" {
		t.Fatalf("a stat with 19 fields: %q", got)
	}
	content = "123 (x)"
	if got := dsProcStart(42); got != "" {
		t.Fatalf("a stat that ends at the comm field: %q", got)
	}
	content = "123 x " + fields(20)
	if got := dsProcStart(42); got != "" {
		t.Fatalf("a stat without a comm field: %q", got)
	}
	content = "123 (x) " + fields(20)
	rerr = errors.New("gone")
	if got := dsProcStart(42); got != "" {
		t.Fatalf("an unreadable stat: %q", got)
	}
}

func TestP3xDsMyNsReadsTheLinkAndIsEmptyOnAnError(t *testing.T) {
	old := dsReadlink
	defer func() { dsReadlink = old }()
	var path string
	dsReadlink = func(p string) (string, error) {
		path = p
		return "pid:[4026531836]", nil
	}
	if got := dsMyNs(); got != "pid:[4026531836]" || path != "/proc/self/ns/pid" {
		t.Fatalf("(%q, %q)", got, path)
	}
	dsReadlink = func(string) (string, error) { return "pid:[1]", errors.New("no link") }
	if got := dsMyNs(); got != "" {
		t.Fatalf("an unreadable link: %q", got)
	}
}

func TestP3xDsAtomicWriteInAMissingDirectoryFailsAtTheTempFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing", "target")
	err := dsAtomicWrite(p, "x", false, nil)
	if err == nil || !strings.Contains(err.Error(), "open ") || strings.Contains(err.Error(), "rename") {
		t.Fatalf("got %v", err)
	}
	if _, serr := os.Stat(filepath.Dir(p)); serr == nil {
		t.Fatal("the directory must not be created")
	}
}

func TestP3xDsHeadMsgOmitsAnAbsentGeneration(t *testing.T) {
	if got := dsHeadMsg(3, "hh", 0, false); got != "head\n3\nhh" {
		t.Fatalf("without a generation: %q", got)
	}
	if got := dsHeadMsg(3, "hh", 7, true); got != "head\n3\nhh\n7" {
		t.Fatalf("with a generation: %q", got)
	}
}

func TestP3xDsMarshalKeepsHTMLAndEmptiesOnAnError(t *testing.T) {
	if got := dsMarshal("<a>&"); got != `"<a>&"` {
		t.Fatalf("html escaped: %q", got)
	}
	if got := dsMarshal(make(chan int)); got != "" {
		t.Fatalf("an unserialisable value: %q", got)
	}
}

func TestP3xDsHolderDeadOfAnUnreadableLegacyLockWaitsOneSecond(t *testing.T) {
	s := &DurableState{}
	for age, want := range map[float64]bool{0: false, 999: false, 1000: false, 1001: true} {
		if got := s.holderDead(nil, age); got != want {
			t.Fatalf("age %v: %v, want %v", age, got, want)
		}
	}
}

func TestP3xOpenUnderARegularFileIsAnIOError(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	n1tWrite(t, f, "x")
	if err := p3xOpenErrAt(filepath.Join(f, "sub")); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func p3xOpenErrAt(dir string) error {
	_, err := OpenDurableState(DurableStateOptions{Dir: dir, LockTimeoutMs: 5_000})
	return err
}

func TestP3xRecoveredReleasesItsMutex(t *testing.T) {
	s := n1tOpen(t, t.TempDir(), nil)
	done := make(chan struct{})
	go func() {
		s.Recovered()
		s.Recovered()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Recovered keeps the mutex locked")
	}
}

func TestP3xSetOfAnUnserialisableValueWritesNothing(t *testing.T) {
	s := n1tOpen(t, t.TempDir(), nil)
	if err := s.Set("k", make(chan int)); n1tCode(err) != DurableInvalid {
		t.Fatalf("got %v", err)
	}
	if v, ok, err := s.Get("k"); v != nil || ok || err != nil {
		t.Fatalf("(%v, %v, %v)", v, ok, err)
	}
	if p := s.Position(); p.Seq != 0 {
		t.Fatalf("position %+v", p)
	}
}

func TestP3xAKeyedHeadWithoutAGenerationVerifies(t *testing.T) {
	d := t.TempDir()
	key := []byte(strings.Repeat("k", 32))
	s := n1tOpen(t, d, func(o *DurableStateOptions) { o.HmacKey = key })
	if err := s.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	pos := s.Position()
	mac := dsMac(key, dsHeadMsg(int64(pos.Seq), pos.Hash, 0, false))
	n1tWrite(t, filepath.Join(d, "state.head"), fmt.Sprintf(`{"seq":%d,"h":%q,"mac":%q}`+"\n", pos.Seq, pos.Hash, mac))
	if _, err := OpenDurableState(DurableStateOptions{Dir: d, HmacKey: key, LockTimeoutMs: 5_000}); err != nil {
		t.Fatalf("a head stamped without a generation: %v", err)
	}
}

func TestP3xAMissingJournalBehindAHeadOrACutIsARollback(t *testing.T) {
	h := strings.Repeat("a", 64)
	d := t.TempDir()
	n1tHead(t, d, 1, h, 1)
	if err := n1tOpenErr(d); n1tCode(err) != DurableRollback || !strings.Contains(err.Error(), "records seq 1") {
		t.Fatalf("head at seq 1: %v", err)
	}
	d = t.TempDir()
	n1tFence(t, d, "state.fence.2-aa", 2, 1, h)
	if err := n1tOpenErr(d); n1tCode(err) != DurableRollback || !strings.Contains(err.Error(), "cut it at seq 1") {
		t.Fatalf("cut at seq 1: %v", err)
	}
}

func TestP3xACutRecordOfAnotherHashIsCorrupt(t *testing.T) {
	d := t.TempDir()
	n1tJournal(t, d, n1tChain(1))
	n1tFence(t, d, "state.fence.2-aa", 2, 1, strings.Repeat("c", 64))
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "is not the record operator recovery cut at") {
		t.Fatalf("got %v", err)
	}
}

func TestP3xAHeadAtTheCutGenerationIsNotAStaleLateHead(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 3, 3)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, recs[0].h, 2)
	n1tFence(t, d, "state.fence.2-aa", 2, 1, recs[0].h)
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "more than one record ahead") {
		t.Fatalf("got %v", err)
	}
}

func TestP3xAnEmptyJournalFileIsAnEmptyState(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.journal"), "")
	s := n1tOpen(t, d, nil)
	if p := s.Position(); p.Seq != 0 {
		t.Fatalf("position %+v", p)
	}
}

func TestP3xOpenAndWriteLeaveNoLockTempFiles(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	if err := s.Set("k", 1); err != nil {
		t.Fatal(err)
	}
	for _, n := range n1tNames(t, d) {
		if strings.HasPrefix(n, "state.lock.tmp-") {
			t.Fatalf("leftover %s", n)
		}
	}
}

func TestP3xWriteFenceOverACorruptFenceSetFailsClosed(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.fence"), "[1]")
	if err := dsWriteFence(d, 1, nil); n1tCode(err) != DurableCorrupt {
		t.Fatalf("got %v", err)
	}
	for _, n := range n1tNames(t, d) {
		if n != "state.fence" {
			t.Fatalf("a refused fence write left %s", n)
		}
	}
}

func TestP3xLegacyRecoveryOverACorruptFenceSetChangesNothing(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.lock"), dsKillDead("n1"))
	n1tWrite(t, filepath.Join(d, "state.fence"), "x")
	_, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, LegacyLock: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}})
	if n1tCode(err) != DurableCorrupt {
		t.Fatalf("got %v", err)
	}
	if !dsExists(filepath.Join(d, "state.lock")) {
		t.Fatal("the legacy lock must stay")
	}
}

func TestP3xLegacyRecoveredLockNameHasSixHexDigits(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.lock"), dsKillDead("n1"))
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, LegacyLock: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}}); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^state\.lock\.legacy-recovered-[0-9]+-[0-9a-f]{6}$`)
	found := false
	for _, n := range n1tNames(t, d) {
		if strings.HasPrefix(n, "state.lock.legacy-recovered-") {
			found = true
			if !re.MatchString(n) {
				t.Fatalf("name %q", n)
			}
		}
	}
	if !found {
		t.Fatal("the legacy lock was not moved aside")
	}
}

func TestP3xRecoveryLeavesNoTempFilesAndReportsAWriteFailure(t *testing.T) {
	holder := &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}
	d := dsKillLockDir(t, dsKillDead("n1"))
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: holder}); err != nil {
		t.Fatal(err)
	}
	for _, n := range n1tNames(t, d) {
		if strings.HasPrefix(n, "state.lock.tmp-") {
			t.Fatalf("leftover %s", n)
		}
	}
	n1tNotRoot(t)
	d = dsKillLockDir(t, dsKillDead("n1"))
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	if err := os.Chmod(d, 0o500); err != nil {
		t.Fatal(err)
	}
	_, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: holder})
	if n1tCode(err) != DurableIO || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("got %v", err)
	}
}

type p3xKv struct {
	getErr, updErr error
	prev           any
	called         int
}

func (k *p3xKv) Get(string) (any, bool, error) { return nil, false, k.getErr }
func (k *p3xKv) Set(string, any) error         { return nil }
func (k *p3xKv) Keys() ([]string, error)       { return nil, nil }
func (k *p3xKv) Update(_ string, fn func(any, bool) (any, bool)) (any, bool, error) {
	if k.updErr != nil {
		return nil, false, k.updErr
	}
	fn(k.prev, true)
	return nil, false, nil
}

func TestP3xDurableAtomicKVPropagatesErrorsAndAbsence(t *testing.T) {
	boom := errors.New("boom")
	if b, ok, err := NewDurableAtomicKV(&p3xKv{}).Get("k"); b != nil || ok || err != nil {
		t.Fatalf("an absent key: (%v, %v, %v)", b, ok, err)
	}
	if _, ok, err := NewDurableAtomicKV(&p3xKv{getErr: boom}).Get("k"); ok || err != boom {
		t.Fatalf("a read error: (%v, %v)", ok, err)
	}
	called := false
	if err := NewDurableAtomicKV(&p3xKv{updErr: boom}).Update("k", func([]byte) []byte { called = true; return nil }); err != boom || called {
		t.Fatalf("an update error: %v called=%v", err, called)
	}
	called = false
	err := NewDurableAtomicKV(&p3xKv{prev: make(chan int)}).Update("k", func([]byte) []byte { called = true; return []byte("1") })
	if err == nil || called {
		t.Fatalf("a previous value that is not JSON: %v called=%v", err, called)
	}
}

func TestP3xHolderDescOfAnEmptyNonceIsUnknown(t *testing.T) {
	s := &DurableState{}
	got := s.holderDesc(&dsLockBody{hasPid: true, pid: 5, hasHost: true, host: "h", hasNonce: true, nonce: ""})
	want := "an incomplete holder record (pid=5 host=h nonce=?); release it with expectedHolder: 'unreadable'"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestP3xHeldLockNonceHasTwentyFourHexDigits(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	var body string
	if _, _, err := s.Update("k", func(any, bool) (any, bool) {
		b, err := os.ReadFile(s.lockFile(uint64(s.myGen)))
		if err != nil {
			t.Error(err)
		}
		body = string(b)
		return nil, false
	}); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`"nonce":"[0-9a-f]{24}"`).MatchString(body) {
		t.Fatalf("lock body %s", body)
	}
}

func TestP3xAJournalThatIsADirectoryIsAnIOError(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "state.journal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := n1tOpenErr(d); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}
