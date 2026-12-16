//go:build darwin

package owner

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// systemParent reads a process's parent from the kernel, which answers for any
// process, and what it was started with, which it gives only for this user's own.
func systemParent(pid int) (parent int, tool string, err error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, "", fmt.Errorf("read process %d: %w", pid, err)
	}
	if int(info.Proc.P_pid) != pid {
		return 0, "", fmt.Errorf("read process %d: no such process", pid)
	}
	if process, err := processOf(pid); err == nil {
		tool = Identify(process)
	}
	return int(info.Eproc.Ppid), tool, nil
}
