package owner

import (
	"errors"
	"os"
	"testing"
)

// processTable stands in for the system's processes: each with its parent and, when
// it is a tool, the tool it is.
type processTable map[int]struct {
	parent int
	tool   string
}

func (table processTable) install(t *testing.T) {
	t.Helper()
	original := parentOf
	parentOf = func(pid int) (int, string, error) {
		found, ok := table[pid]
		if !ok {
			return 0, "", errors.New("no such process")
		}
		return found.parent, found.tool, nil
	}
	t.Cleanup(func() { parentOf = original })
}

func TestACommandIsPutDownToTheToolThatStartedIt(t *testing.T) {
	processTable{
		50:  {parent: 1},                  // a terminal
		100: {parent: 50, tool: "claude"}, // the tool
		110: {parent: 100},                // the shell it runs commands in
		120: {parent: 110},                // the command
		// Another tool, started by a command of the first.
		130: {parent: 110, tool: "codex"},
		140: {parent: 130},
		// A command typed in the terminal, and one whose parent has gone.
		200: {parent: 50},
		300: {parent: 999},
		// Two processes that name each other: no real system has them.
		400: {parent: 401},
		401: {parent: 400},
	}.install(t)
	for pid, want := range map[int]string{
		120: "claude", 110: "claude", 100: "claude",
		140: "codex", 130: "codex",
		200: "", 300: "", 400: "", 50: "", 1: "", 0: "", 555: "",
	} {
		if got := ToolAbove(pid); got != want {
			t.Errorf("process %d: %q, want %q", pid, got, want)
		}
	}
}

// Whatever runs the tests, this process can be read where the system has a way to,
// and the answer is the same asked twice.
func TestThisProcessIsRead(t *testing.T) {
	if _, _, err := systemParent(os.Getpid()); err != nil && !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if first, second := ToolAbove(os.Getpid()), ToolAbove(os.Getpid()); first != second {
		t.Errorf("asked twice: %q, then %q", first, second)
	}
}
