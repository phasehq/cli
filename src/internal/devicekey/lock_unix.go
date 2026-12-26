//go:build !windows

package devicekey

import (
	"os"
	"syscall"
)

// lockFile blocks until this process holds the exclusive lock on path. The
// lock goes when the file is closed, so a login that dies leaves none.
func lockFile(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}
