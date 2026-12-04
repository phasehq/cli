//go:build !linux

package cmd

import (
	"os/exec"
	"strconv"
)

// processCommand asks the system's own ps for a process's command line, and
// processListing for its user and its command line.
func processCommand(pid int) ([]byte, error) {
	return exec.Command(psPath, "-p", strconv.Itoa(pid), "-o", "command=").Output()
}

func processListing(pid int) ([]byte, error) {
	return exec.Command(psPath, "-p", strconv.Itoa(pid), "-o", "uid=", "-o", "command=").Output()
}
