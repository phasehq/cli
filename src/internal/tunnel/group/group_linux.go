//go:build linux

// Package group decides, as a program starts, what becomes of the group it was
// started with.
//
// On Linux the helper's copy of Phase is root's, and belongs to a group that has
// no members, with the set-group-ID bit. The kernel gives a process started from
// that file the group, and only when the start is a clean one: not while another
// program traces it, not after "no new privileges", not inside a user namespace of
// the user's own making. The helper knows its engine by that group. So every run
// of the copy gives the group up at once, except the engine, which keeps it as
// its saved group and nothing more. With it the engine can say who it is to the
// helper (control.SavedGroup), and while it holds it the kernel lets none of the
// user's other programs trace it or read its memory.
package group

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// EngineInvocation reports whether a program was started as the engine.
func EngineInvocation(arguments []string) bool {
	return len(arguments) >= 3 && arguments[1] == "tunnel" && arguments[2] == "engine"
}

// KeepOrDrop gives up a group the process was given by the file it started from:
// real, effective and saved, unless it is the engine and not root, which keeps it
// as its saved group. A process that was given none is left as it is. Either way
// a process that was given one can no longer be traced or have its memory read by
// the user's other programs, nor leave a core file behind.
func KeepOrDrop(engine bool) {
	real, effective, saved := unix.Getresgid()
	if effective == real && saved == real {
		return
	}
	given := effective
	if given == real {
		given = saved
	}
	keep := real
	if engine && os.Getuid() != 0 {
		keep = given
	}
	// Every thread, which is what the standard library's call sees to.
	if err := syscall.Setresgid(real, real, keep); err != nil {
		// A process that can't give the group up must not go on holding it.
		fmt.Fprintln(os.Stderr, "phase: couldn't give up the group this program was started with:", err)
		os.Exit(1)
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
