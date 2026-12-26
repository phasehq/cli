//go:build !linux

package helper

import (
	"io"
	"os"
)

// LogOutput is where the helper writes what it does: whatever started it keeps it.
func LogOutput() io.Writer { return os.Stderr }
