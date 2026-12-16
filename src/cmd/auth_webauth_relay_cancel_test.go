//go:build !windows

package cmd

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// Ctrl-C while the CLI waits ends the login, and the Console is told to drop
// the request: one nobody waits for must not be approved later, for a token
// nobody would receive.
func TestRelayedLoginCancelledWithCtrlCDropsTheRequest(t *testing.T) {
	console := newRelayConsole(t)
	console.final = "pending"
	isolateLogin(t, console.server.URL)
	sleeps := 0
	webAuthSleep = func(ctx context.Context, _ time.Duration) error {
		// The first sleep is before the first poll. At the second the CLI is
		// waiting on a pending request: the person presses Ctrl-C.
		if sleeps++; sleeps < 2 {
			return nil
		}
		if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
			t.Errorf("send the interrupt: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the interrupt did not end the wait")
		}
		return ctx.Err()
	}

	_, _, err := runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "The login was cancelled." {
		t.Fatalf("err = %v", err)
	}
	opens, polls, completes, _, _ := console.snapshot()
	if len(opens) != 1 || polls != 1 || completes != 1 {
		t.Fatalf("%d opens, %d polls, %d completes", len(opens), polls, completes)
	}
	noLoginSaved(t)
}
