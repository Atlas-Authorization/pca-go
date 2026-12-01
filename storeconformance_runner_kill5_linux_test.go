package pca

import (
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
)

// k17xFdClosingAdapter's client closes the descriptor of the history file when it is closed itself, so the recorder's own close fails.
type k17xFdClosingAdapter struct {
	file   string
	closed atomic.Bool
}

func (a *k17xFdClosingAdapter) Name() string                    { return "k17x-fd" }
func (a *k17xFdClosingAdapter) Capabilities() StoreCapabilities { return StoreCapabilities{} }
func (a *k17xFdClosingAdapter) Open() (StoreClient, error)      { return &k17xFdClosingClient{a}, nil }

type k17xFdClosingClient struct{ a *k17xFdClosingAdapter }

func (c *k17xFdClosingClient) Close() error {
	want, err := filepath.EvalSymlinks(c.a.file)
	if err != nil {
		return err
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, e := range ents {
		if target, lerr := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); lerr == nil && target == want {
			if n, aerr := strconv.Atoi(e.Name()); aerr == nil && syscall.Close(n) == nil {
				c.a.closed.Store(true)
			}
		}
	}
	return nil
}

// A history file that cannot be closed is the worker's error.
func TestK17xStoreWorkerReturnsTheRecorderCloseError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "h.jsonl")
	a := &k17xFdClosingAdapter{file: file}
	StoreRegisterAdapter("k17x-fd", func(map[string]string) (StoreAdapter, error) { return a, nil })
	err := StoreWorkerMain(k17xWorkerCfg("k17x-fd", file, 1, StoreClock()-1))
	if !a.closed.Load() {
		t.Fatal("precondition: the history file descriptor was found and closed")
	}
	if err == nil {
		t.Fatal("closing an already closed history file must be reported")
	}
}
