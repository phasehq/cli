package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/pkg/ai"
)

// A helper that turns the engine away will turn it away again: it is not the program
// the helper was installed with. The engine says so once, keeps the reason where
// phase status reads it, and asks again only now and then, where an ordinary failure
// is tried again every second.
func TestAnEngineTheHelperTurnsAwaySaysSoAndAsksRarely(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("no engine attaches here")
	}
	directory, err := os.MkdirTemp("", "pe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	path := filepath.Join(directory, "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var (
		asks    atomic.Int32
		refuses atomic.Bool
	)
	refuses.Store(true)
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			conn := control.Wrap(raw)
			var request control.Request
			if conn.Receive(&request, 5*time.Second) == nil && request.Op == control.OpAttach {
				asks.Add(1)
				if refuses.Load() {
					_ = conn.Send(control.Reply{Error: "this program isn't the engine", Refused: true})
				}
			}
			_ = raw.Close()
		}
	}()
	original := refusedWait
	refusedWait = 400 * time.Millisecond
	t.Cleanup(func() { refusedWait = original })
	var (
		mu    sync.Mutex
		lines []string
	)
	ready := make(chan struct{})
	close(ready)
	link := &helperLink{path: path, ready: ready, logf: func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		link.run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	said := func(part string) int {
		mu.Lock()
		defer mu.Unlock()
		count := 0
		for _, line := range lines {
			if strings.Contains(line, part) {
				count++
			}
		}
		return count
	}
	waitFor := func(what string, condition func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !condition(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s never happened", what)
			}
		}
	}
	waitFor("the refusal being kept", func() bool { return link.refusal() == "this program isn't the engine" })
	if link.linked() {
		t.Fatal("an engine that was turned away says it is attached")
	}
	// Asked again after the wait, and the refusal is said once however often.
	waitFor("asking again", func() bool { return asks.Load() >= 3 })
	if got := said("the helper turned this engine away: this program isn't the engine"); got != 1 {
		t.Fatalf("three refusals were logged %d times", got)
	}
	// An ordinary failure is no refusal: the reason goes, and it is logged as before.
	refuses.Store(false)
	waitFor("the refusal being let go", func() bool { return link.refusal() == "" })
	waitFor("the failure being logged", func() bool { return said("helper: ") >= 1 })
}

// The engine sends on unread what Phase's own proxies send. It knows them by the
// files they run from: what the CLI that started it named, the engine's own file,
// the hooks' helper, and the phase on PATH.
func TestPhasesOwnProxiesAreKnownByTheFilesTheyRunFrom(t *testing.T) {
	directory := t.TempDir()
	name := "phase"
	if goruntime.GOOS == "windows" {
		name += ".exe"
	}
	onPath := filepath.Join(directory, name)
	if err := os.WriteFile(onPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hook, err := ai.DefaultSharedHookExecutablePath()
	if err != nil {
		t.Fatal(err)
	}
	got := phaseProxyExecutables([]string{"/Users/someone/.local/bin/phase"})
	for _, want := range []string{"/Users/someone/.local/bin/phase", self, hook, onPath} {
		if !slices.Contains(got, want) {
			t.Errorf("%q isn't among %q", want, got)
		}
	}
	// With nothing named and no phase on PATH, the engine's own file and the hooks'.
	t.Setenv("PATH", t.TempDir())
	if got := phaseProxyExecutables(nil); !slices.Equal(got, []string{self, hook}) {
		t.Errorf("got %q", got)
	}
}
