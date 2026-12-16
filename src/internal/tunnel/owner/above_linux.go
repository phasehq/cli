//go:build linux

package owner

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// systemParent reads a process's parent from the kernel's own record of it, which
// any user may read, and the file it runs, which only its own user may.
func systemParent(pid int) (parent int, tool string, err error) {
	directory := procPath + "/" + strconv.Itoa(pid)
	content, err := os.ReadFile(directory + "/stat")
	if err != nil {
		return 0, "", fmt.Errorf("read process %d: %w", pid, err)
	}
	// The second field is the program's name in brackets and may hold anything,
	// so the fields are counted from the last bracket: the parent is the second
	// after it.
	end := strings.LastIndexByte(string(content), ')')
	fields := strings.Fields(string(content[max(end, 0)+1:]))
	if end < 0 || len(fields) < 2 {
		return 0, "", errors.New("the process's record is malformed")
	}
	if parent, err = strconv.Atoi(fields[1]); err != nil {
		return 0, "", errors.New("the process's record is malformed")
	}
	if info, err := os.Stat(directory); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if process, err := processOf(pid, int(stat.Uid)); err == nil {
				tool = Identify(process)
			}
		}
	}
	return parent, tool, nil
}
