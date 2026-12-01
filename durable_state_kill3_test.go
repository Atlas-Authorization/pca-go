//go:build unix

package pca

// Survivor kills for the durable state store: file fixtures (torn or corrupt journal, stale heads and fences, stale and
// foreign lock files), lock-lost races simulated from inside an Update callback, and child-process crashes.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func n1tCode(err error) DurableStateErrorCode {
	if de, ok := err.(*DurableStateError); ok {
		return de.Code
	}
	return ""
}

func n1tNotRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permission bits")
	}
}

func n1tWrite(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func n1tOpen(t *testing.T, d string, mod func(*DurableStateOptions)) *DurableState {
	t.Helper()
	o := DurableStateOptions{Dir: d, LockTimeoutMs: 5_000}
	if mod != nil {
		mod(&o)
	}
	s, err := OpenDurableState(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func n1tOpenErr(d string) error {
	_, err := OpenDurableState(DurableStateOptions{Dir: d, LockTimeoutMs: 5_000})
	return err
}

// n1tChain is a valid hash chain of set records, one per given lock generation.
func n1tChain(gens ...int64) []dsRec {
	prev := dsGenesis
	var out []dsRec
	for i, g := range gens {
		seq := int64(i + 1)
		r := dsRec{seq: seq, prev: prev, op: "set", payload: fmt.Sprintf("k%d\n%d", seq, seq), ts: 1000 + seq, gen: g, hasGen: true}
		r.h = dsRecHash(r.seq, r.prev, r.op, r.payload, r.ts, r.gen, r.hasGen)
		out = append(out, r)
		prev = r.h
	}
	return out
}

func n1tJournal(t *testing.T, d string, recs []dsRec) {
	t.Helper()
	lines := make([]string, len(recs))
	for i, r := range recs {
		lines[i] = dsRecLine(r)
	}
	n1tWrite(t, filepath.Join(d, "state.journal"), strings.Join(lines, "\n")+"\n")
}

func n1tHead(t *testing.T, d string, seq int64, h string, gen int64) {
	t.Helper()
	n1tWrite(t, filepath.Join(d, "state.head"), fmt.Sprintf(`{"seq":%d,"h":%q,"gen":%d}`+"\n", seq, h, gen))
}

func n1tFence(t *testing.T, d, name string, gen, seq int64, h string) {
	t.Helper()
	n1tWrite(t, filepath.Join(d, name), fmt.Sprintf(`{"v":1,"fence":{"gen":%d,"seq":%d,"h":%q}}`, gen, seq, h))
}

func n1tDeadRecovering(t *testing.T, d string, gen uint64, recovering int) {
	t.Helper()
	body := fmt.Sprintf(`{"st":"held","pid":999999999,"host":%s,"nonce":"n","recovering":%d}`, dsJS(dsHostname()), recovering)
	n1tWrite(t, filepath.Join(d, fmt.Sprintf("state.lock.%d", gen)), body)
}

func n1tNames(t *testing.T, d string) []string {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// ---- small file helpers ----

func TestN1tListDirOfAMissingDirectoryIsAnIOError(t *testing.T) {
	if _, err := dsListDir(filepath.Join(t.TempDir(), "nope")); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tReadFencesOfAMissingDirectoryIsAnIOError(t *testing.T) {
	if _, err := ReadDurableFences(filepath.Join(t.TempDir(), "nope")); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tWriteExclRefusesAnExistingFileWithTheCreateError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	n1tWrite(t, p, "keep")
	err := dsWriteExcl(p, "x")
	if n1tCode(err) != DurableIO || !strings.Contains(err.Error(), "file exists") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "keep" {
		t.Fatalf("content %q", b)
	}
}

func TestN1tAtomicWriteTempNameCheckAndRenameFailure(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "target")
	var seen []string
	err := dsAtomicWrite(p, "data", false, func() error {
		seen = n1tNames(t, d)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^target\.tmp-` + strconv.Itoa(os.Getpid()) + `-[0-9a-f]{12}$`)
	if len(seen) != 1 || !re.MatchString(seen[0]) {
		t.Fatalf("temp name %v", seen)
	}
	if b, _ := os.ReadFile(p); string(b) != "data" {
		t.Fatalf("content %q", b)
	}
	// a refusing beforeRename check is returned as is, writes nothing and leaves no temp file
	d2 := t.TempDir()
	stop := fmt.Errorf("stop")
	if got := dsAtomicWrite(filepath.Join(d2, "t"), "x", false, func() error { return stop }); got != stop {
		t.Fatalf("got %v", got)
	}
	if names := n1tNames(t, d2); len(names) != 0 {
		t.Fatalf("left behind %v", names)
	}
	// a rename that cannot happen (the target is a directory) is an I/O error
	d3 := t.TempDir()
	if err := os.Mkdir(filepath.Join(d3, "t"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := dsAtomicWrite(filepath.Join(d3, "t"), "x", false, nil); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tProbeLinksReportsAFailureAndLeavesNothingBehind(t *testing.T) {
	s := &DurableState{dir: filepath.Join(t.TempDir(), "nope")}
	err := s.probeLinks()
	if n1tCode(err) != DurableLinkUnsupported || !strings.Contains(err.Error(), "(ENOENT)") {
		t.Fatalf("got %v", err)
	}
	d := t.TempDir()
	if err := (&DurableState{dir: d}).probeLinks(); err != nil {
		t.Fatal(err)
	}
	if names := n1tNames(t, d); len(names) != 0 {
		t.Fatalf("probe left %v", names)
	}
}

func TestN1tGcLocksRemovesTempFilesOfDeadProcessesOnly(t *testing.T) {
	d := t.TempDir()
	dead := "state.lock.tmp-999999999-abc"
	mine := "state.lock.tmp-" + strconv.Itoa(os.Getpid()) + "-abc"
	odd := "state.lock.tmp-notanumber-abc"
	for _, n := range []string{dead, mine, odd} {
		n1tWrite(t, filepath.Join(d, n), "x")
	}
	(&DurableState{dir: d}).gcLocks(0)
	for _, keep := range []string{mine, odd} {
		if _, err := os.Lstat(filepath.Join(d, keep)); err != nil {
			t.Fatalf("%s must stay: %v", keep, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(d, dead)); err == nil {
		t.Fatal("the dead process's temp file must be collected")
	}
}

// ---- operator recovery ----

func TestN1tRecoverIncompleteHolderMessageClipsTheRecordTo160(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.lock.1"), `{"st":"held","pid":1,"pad":"`+strings.Repeat("a", 300)+`"}`)
	_, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: &DurableLockHolder{Host: "h", Pid: 1, Nonce: "n"}})
	want := "incomplete holder record (" + `{"pad":"` + strings.Repeat("a", 152) + ")"
	if n1tCode(err) != DurableInvalid || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v", err)
	}
}

func TestN1tRecoverOfAMissingDirectoryIsAnIOError(t *testing.T) {
	_, err := RecoverDurableState(RecoverDurableStateOptions{Dir: filepath.Join(t.TempDir(), "nope"), Force: true, ExpectedUnreadable: true})
	if n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tRecoverFenceFileNameHasTwelveHexDigits(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.lock.1"), `{"st":"held","pid":999999999,"host":"gone","nonce":"n1","t":1}`)
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}}); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^state\.fence\.2-[0-9a-f]{12}$`)
	n := 0
	for _, name := range n1tNames(t, d) {
		if re.MatchString(name) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("fence files in %v", n1tNames(t, d))
	}
}

// ---- open and load ----

func TestN1tMaxValueBytesDefaultsToOneMebibyteOfCodeUnits(t *testing.T) {
	s := n1tOpen(t, t.TempDir(), nil)
	// the JSON text of a string adds two quote characters
	if _, err := s.encode(strings.Repeat("a", 1048574)); err != nil {
		t.Fatalf("exactly the limit: %v", err)
	}
	if _, err := s.encode(strings.Repeat("a", 1048575)); n1tCode(err) != DurableTooLarge {
		t.Fatalf("one over the limit: %v", err)
	}
}

func TestN1tOpenLeavesNoProbeFilesBehind(t *testing.T) {
	d := t.TempDir()
	n1tOpen(t, d, nil)
	for _, n := range n1tNames(t, d) {
		if strings.HasPrefix(n, "state.probe") {
			t.Fatalf("leftover %s", n)
		}
	}
}

func TestN1tAnUnreadableHeadIsAnIOErrorNotACorruptOne(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "state.head"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := n1tOpenErr(d); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tJournalLineWithABadHashIsAShapeError(t *testing.T) {
	for _, h := range []string{`,"h":"zz"`, `,"h":5`, `,"h":null`, ``} {
		d := t.TempDir()
		n1tWrite(t, filepath.Join(d, "state.journal"), `{"seq":1,"prev":"`+dsGenesis+`","op":"set","payload":"k\n1","ts":1`+h+"}\n")
		err := n1tOpenErr(d)
		if n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "journal line 1 has an invalid shape") {
			t.Fatalf("%q: %v", h, err)
		}
	}
}

func TestN1tAStaleLateHeadBehindARecoveryCutIsAccepted(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 3, 3)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, recs[0].h, 1)
	n1tFence(t, d, "state.fence.2-aa", 2, 1, recs[0].h)
	s := n1tOpen(t, d, nil)
	if s.Position().Seq != 3 {
		t.Fatalf("position %+v", s.Position())
	}
}

func TestN1tAHeadTwoRecordsBehindWithoutACutIsCorrupt(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 1, 1)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, recs[0].h, 1)
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "more than one record ahead") {
		t.Fatalf("got %v", err)
	}
}

func TestN1tACutAtTheJournalTailDoesNotExcuseAStaleHead(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 2, 2)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, recs[0].h, 1)
	n1tFence(t, d, "state.fence.2-aa", 2, 3, recs[2].h)
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "more than one record ahead") {
		t.Fatalf("got %v", err)
	}
}

func TestN1tAJournalTailNotChainedFromTheHeadIsCorrupt(t *testing.T) {
	d := t.TempDir()
	recs := n1tChain(1, 1)
	n1tJournal(t, d, recs)
	n1tHead(t, d, 1, strings.Repeat("c", 64), 1)
	if err := n1tOpenErr(d); n1tCode(err) != DurableCorrupt || !strings.Contains(err.Error(), "not chained from state.head") {
		t.Fatalf("got %v", err)
	}
}

func TestN1tQuarantineTagIsTheClockAndSixHexDigits(t *testing.T) {
	d := t.TempDir()
	n1tWrite(t, filepath.Join(d, "state.journal"), "garbage\n")
	s := n1tOpen(t, d, func(o *DurableStateOptions) {
		o.RecoverFromCorruption = true
		o.Now = func() int64 { return 777 }
	})
	if !s.Recovered() {
		t.Fatal("must report the recovery")
	}
	re := regexp.MustCompile(`^state\.journal\.quarantine-777-[0-9a-f]{6}$`)
	for _, n := range n1tNames(t, d) {
		if re.MatchString(n) {
			return
		}
	}
	t.Fatalf("no quarantined journal in %v", n1tNames(t, d))
}

// ---- the operations over corrupt state ----

func TestN1tOperationsOverACorruptJournalFailClosed(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	n1tWrite(t, filepath.Join(d, "state.journal"), "garbage\n")
	if _, err := s.Keys(); n1tCode(err) != DurableCorrupt {
		t.Fatalf("Keys: %v", err)
	}
	if err := s.Set("k", 1); n1tCode(err) != DurableCorrupt {
		t.Fatalf("Set: %v", err)
	}
	if _, _, err := s.Get("k"); n1tCode(err) != DurableCorrupt {
		t.Fatalf("Get: %v", err)
	}
}

func TestN1tUpdateWithAnInvalidKeyIsNeverFound(t *testing.T) {
	s := n1tOpen(t, t.TempDir(), nil)
	for _, k := range []string{"", "a\nb"} {
		v, ok, err := s.Update(k, func(any, bool) (any, bool) { return 1, true })
		if n1tCode(err) != DurableInvalid || ok || v != nil {
			t.Fatalf("%q: %v %v %v", k, v, ok, err)
		}
	}
}

// ---- the lock ----

func TestN1tAnEmptiedDirectoryReportsTheListingError(t *testing.T) {
	d := filepath.Join(t.TempDir(), "st")
	s := n1tOpen(t, d, nil)
	if err := os.RemoveAll(d); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.Get("k")
	if want := "io: open " + d + ": no such file or directory"; err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
}

func n1tTamperedUpdate(t *testing.T, tamper func(d string, top uint64)) (uint64, error) {
	t.Helper()
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	if err := s.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	var top uint64
	_, _, err := s.Update("k", func(any, bool) (any, bool) {
		g, terr := dsTopGenIn(d)
		if terr != nil {
			t.Fatal(terr)
		}
		top = g
		tamper(d, g)
		return "new", true
	})
	return top, err
}

func TestN1tASupersededLockIsReportedWithItsState(t *testing.T) {
	cases := []struct{ body, st string }{
		{`{"st":"free"}`, "free"},
		{`{"st":"held","pid":1,"host":"x","nonce":"other"}`, "held"},
		{`{`, "unreadable"},
	}
	for _, c := range cases {
		top, err := n1tTamperedUpdate(t, func(d string, top uint64) {
			n1tWrite(t, filepath.Join(d, fmt.Sprintf("state.lock.%d", top+1)), c.body)
		})
		want := fmt.Sprintf("lock-lost: the state lock is no longer held by this writer (generation %d, highest %d %s); nothing was written", top, top+1, c.st)
		if err == nil || err.Error() != want {
			t.Fatalf("%s: got %v want %s", c.st, err, want)
		}
	}
}

func TestN1tGenerationZeroIsNotALockGeneration(t *testing.T) {
	top, err := n1tTamperedUpdate(t, func(d string, _ uint64) {
		re := regexp.MustCompile(`^state\.lock\.[0-9]+$`)
		for _, n := range n1tNames(t, d) {
			if re.MatchString(n) {
				if err := os.Remove(filepath.Join(d, n)); err != nil {
					t.Fatal(err)
				}
			}
		}
		n1tWrite(t, filepath.Join(d, "state.lock.0"), `{"st":"held","pid":1,"host":"x","nonce":"z"}`)
	})
	want := fmt.Sprintf("lock-lost: the state lock is no longer held by this writer (generation %d, highest 0 unreadable); nothing was written", top)
	if err == nil || err.Error() != want {
		t.Fatalf("got %v want %s", err, want)
	}
}

func TestN1tAnUnlistableDirectoryAtTheLockRecheckIsAnIOError(t *testing.T) {
	n1tNotRoot(t)
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	if err := s.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	_, _, err := s.Update("k", func(any, bool) (any, bool) {
		if err := os.Chmod(d, 0o300); err != nil {
			t.Fatal(err)
		}
		return "new", true
	})
	if n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tAFailedHeadWriteFailsTheCommit(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	if err := s.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.Update("k", func(any, bool) (any, bool) {
		hp := filepath.Join(d, "state.head")
		if err := os.Remove(hp); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(hp, 0o700); err != nil {
			t.Fatal(err)
		}
		return "new", true
	})
	if n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tAnUnwritableDirectoryFailsTheLockAcquisition(t *testing.T) {
	n1tNotRoot(t)
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	if err := os.Chmod(d, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get("k"); n1tCode(err) != DurableIO {
		t.Fatalf("got %v", err)
	}
}

func TestN1tAnOldUnreadableLegacyLockDoesNotBlock(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "state.lock")
	n1tWrite(t, p, "{")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	n1tOpen(t, d, func(o *DurableStateOptions) { o.LockTimeoutMs = 300 })
}

func TestN1tADanglingLegacyLockBlocks(t *testing.T) {
	d := t.TempDir()
	if err := os.Symlink(filepath.Join(d, "missing"), filepath.Join(d, "state.lock")); err != nil {
		t.Fatal(err)
	}
	_, err := OpenDurableState(DurableStateOptions{Dir: d, LockTimeoutMs: 300})
	if n1tCode(err) != DurableLockTimeout || !strings.Contains(err.Error(), "legacy single-file lock") {
		t.Fatalf("got %v", err)
	}
}

func TestN1tTakeoverOfARecoveringLockCarriesTheMarkAndFences(t *testing.T) {
	d := t.TempDir()
	n1tDeadRecovering(t, d, 1, 5)
	n1tOpen(t, d, nil)
	b, err := os.ReadFile(filepath.Join(d, "state.lock.2"))
	if err != nil {
		t.Fatal(err)
	}
	v, ok := dsParse(string(b))
	if !ok {
		t.Fatalf("lock body %s", b)
	}
	m := v.(map[string]any)
	if m["recovering"] != json.Number("5") {
		t.Fatalf("recovering %v", m["recovering"])
	}
	start := dsProcStart(float64(os.Getpid()))
	st, has := m["start"]
	if start == "" && has || start != "" && (!has || st != start) {
		t.Fatalf("start %v (%v), process start %q", st, has, start)
	}
	fs, err := ReadDurableFences(d)
	if err != nil || len(fs) != 1 || fs[0].Gen != 2 || fs[0].Seq != 0 || fs[0].H != dsGenesis {
		t.Fatalf("fences %v %v", fs, err)
	}
}

func TestN1tTakeoverFencesBeforeTheBodyRuns(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	if err := s.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	top, err := dsTopGenIn(d)
	if err != nil {
		t.Fatal(err)
	}
	n1tDeadRecovering(t, d, top+1, 0)
	v, ok, err := s.Get("k")
	if err != nil || !ok || v != "v" {
		t.Fatalf("Get: %v %v %v", v, ok, err)
	}
	fs, err := ReadDurableFences(d)
	if err != nil || len(fs) != 1 || fs[0].Gen != int64(top+2) || fs[0].Seq != 1 {
		t.Fatalf("fences %v %v (top %d)", fs, err, top)
	}
}

func TestN1tTakeoverFailsWhenTheFenceSetIsCorrupt(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	top, err := dsTopGenIn(d)
	if err != nil {
		t.Fatal(err)
	}
	n1tWrite(t, filepath.Join(d, "state.fence"), "x")
	n1tDeadRecovering(t, d, top+1, 0)
	if _, _, err := s.Get("k"); n1tCode(err) != DurableCorrupt {
		t.Fatalf("got %v", err)
	}
}

// TestN1tTakeoverCrashChild is the child body of the takeover crash test (a no-op in a normal run).
func TestN1tTakeoverCrashChild(t *testing.T) {
	d := os.Getenv("PCA_N1T_DIR")
	if d == "" {
		return
	}
	_, err := OpenDurableState(DurableStateOptions{Dir: d, LockTimeoutMs: 5_000})
	t.Fatalf("the process must have been killed: %v", err)
}

func TestN1tTakeoverCrashPoints(t *testing.T) {
	for _, point := range []string{"takeover-after-lock", "takeover-after-fence-temp"} {
		d := t.TempDir()
		n1tDeadRecovering(t, d, 1, 5)
		c := exec.Command(os.Args[0], "-test.run=^TestN1tTakeoverCrashChild$")
		c.Env = append(os.Environ(), "PCA_N1T_DIR="+d, "PCA_DURABLE_TEST=1", DurableRecoverCrashEnv+"="+point)
		err := c.Run()
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s: the child must die by SIGKILL, got %v", point, err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("%s: the child must die by SIGKILL, got %v", point, err)
		}
		if _, err := os.Stat(filepath.Join(d, "state.lock.2")); err != nil {
			t.Fatalf("%s: the takeover lock must exist: %v", point, err)
		}
		if fs, err := ReadDurableFences(d); err != nil || len(fs) != 0 {
			t.Fatalf("%s: no fence may be committed yet: %v %v", point, fs, err)
		}
	}
}

func TestN1tOnlySeventeenLockGenerationsAreKept(t *testing.T) {
	d := t.TempDir()
	s := n1tOpen(t, d, nil)
	for i := 0; i < 20; i++ {
		if err := s.Set(fmt.Sprint("k", i), i); err != nil {
			t.Fatal(err)
		}
	}
	re := regexp.MustCompile(`^state\.lock\.[0-9]+$`)
	count := 0
	_, _, err := s.Update("k0", func(any, bool) (any, bool) {
		for _, n := range n1tNames(t, d) {
			if re.MatchString(n) {
				count++
			}
		}
		return nil, false
	})
	if err != nil {
		t.Fatal(err)
	}
	if count != 17 {
		t.Fatalf("%d lock generations present while holding", count)
	}
}

func TestN1tHolderDeadNoticesAReusedPid(t *testing.T) {
	cur := dsProcStart(float64(os.Getpid()))
	if cur == "" {
		t.Skip("no /proc process start time on this platform")
	}
	s := &DurableState{}
	b := &dsLockBody{hasPid: true, pid: float64(os.Getpid()), hasHost: true, host: dsHostname(), start: cur + "0"}
	if !s.holderDead(b, 0) {
		t.Fatal("a pid whose start time changed was reused by another process")
	}
	b.start = cur
	if s.holderDead(b, 0) {
		t.Fatal("the same process is alive")
	}
}

// ---- head repair ----

func TestN1tRepairHeadWritesOnlyAMissingOrBehindHead(t *testing.T) {
	d := t.TempDir()
	hp := filepath.Join(d, "state.head")
	s := n1tOpen(t, d, nil)
	noop := func(any, bool) (any, bool) { return nil, false }
	readHead := func() string {
		b, err := os.ReadFile(hp)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := s.Set("k", "a"); err != nil {
		t.Fatal(err)
	}
	h1 := readHead()
	// an up to date head is left alone (a rewrite would stamp a newer generation)
	if _, _, err := s.Update("k", noop); err != nil {
		t.Fatal(err)
	}
	if got := readHead(); got != h1 {
		t.Fatalf("head rewritten:\n%s\n%s", h1, got)
	}
	// a missing head is written
	if err := os.Remove(hp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Update("k", noop); err != nil {
		t.Fatal(err)
	}
	if got := readHead(); !strings.Contains(got, `"seq":1,`) {
		t.Fatalf("missing head not written: %s", got)
	}
	// a head one record behind is brought up to date
	if err := s.Set("k", "b"); err != nil {
		t.Fatal(err)
	}
	h2 := readHead()
	if !strings.Contains(h2, `"seq":2,`) {
		t.Fatalf("head after the second set: %s", h2)
	}
	n1tWrite(t, hp, h1)
	if _, _, err := s.Update("k", noop); err != nil {
		t.Fatal(err)
	}
	if got := readHead(); !strings.Contains(got, `"seq":2,`) {
		t.Fatalf("behind head not repaired: %s", got)
	}
}
