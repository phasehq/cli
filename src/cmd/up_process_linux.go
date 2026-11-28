//go:build linux

package cmd

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// systemPS is where ps is when nothing has replaced it.
const systemPS = "/bin/ps"

// processCommand reads a process's command line, and processListing its user and
// its command line, in the words ps would use. They are read from the kernel
// itself: a small image has no ps, and BusyBox's takes other options. A test that
// puts its own ps in place of the system's is asked instead.
func processCommand(pid int) ([]byte, error) {
	if psPath != systemPS {
		return exec.Command(psPath, "-p", strconv.Itoa(pid), "-o", "command=").Output()
	}
	command, err := kernelCommandLine(pid)
	return []byte(command + "\n"), err
}

func processListing(pid int) ([]byte, error) {
	if psPath != systemPS {
		return exec.Command(psPath, "-p", strconv.Itoa(pid), "-o", "uid=", "-o", "command=").Output()
	}
	command, err := kernelCommandLine(pid)
	if err != nil {
		return nil, err
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		// "Uid:" is followed by the real user, then the others.
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "Uid:" {
			return []byte(fields[1] + " " + command + "\n"), nil
		}
	}
	return nil, errors.New("the process's user isn't listed")
}

func kernelCommandLine(pid int) (string, error) {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return "", err
	}
	if len(content) == 0 {
		return "", errors.New("the process has no command line")
	}
	return strings.Join(strings.Split(strings.TrimRight(string(content), "\x00"), "\x00"), " "), nil
}
