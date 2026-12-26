package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// The sweep removes leftovers from ~/.phase/ai: leases, run environments and
// failure records of processes that are gone, empty event-spool folders and
// stale temporary files. Everything else there is kept until its owner, a logout
// or phase ai disable removes it. A new kind of file needs a place in it.

const (
	aiSweepTemporaryAge = time.Hour
	aiSweepSpoolAge     = 10 * time.Minute
	eventSpoolDirectory = "event-spool"
)

var (
	runtimeFailurePattern = regexp.MustCompile(`^runtime-([0-9a-f]{32})\.error\.json$`)
	spoolSessionPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// sweepAIDirectory removes leftovers from ~/.phase/ai: leases whose session or
// daemon is gone, empty event-spool folders, the environment folders of runs
// that are gone, failure records of other daemons and stale temporary files.
// It touches only names Phase writes, directly inside the directory
// (and event-spool and run), never follows symlinks, and is safe beside live
// sessions: leases are judged under the lease registry lock, CA files under
// the CA lock, lock files are removed only while held, and spool folders only
// when empty and idle.
func sweepAIDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("Phase AI directory is not a directory")
	}
	var errs []error
	if err := phaseproxy.SweepCAFiles(directory); err != nil {
		errs = append(errs, err)
	}
	live := liveHookRuntimeGeneration(directory)
	if _, _, err := activeSessionLeases(directory, live, time.Now()); err != nil {
		errs = append(errs, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	now := time.Now()
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(directory, name)
		if !entry.Type().IsRegular() {
			continue
		}
		switch {
		case runtimeFailurePattern.MatchString(name):
			if live == "" || runtimeFailurePattern.FindStringSubmatch(name)[1] != live {
				errs = append(errs, removeIfExists(path))
			}
		case strings.HasPrefix(name, ".phase-runtime-"):
			if fileInfo, err := entry.Info(); err == nil && now.Sub(fileInfo.ModTime()) > aiSweepTemporaryAge {
				errs = append(errs, removeIfExists(path))
			}
		}
	}
	errs = append(errs, sweepEventSpool(filepath.Join(directory, eventSpoolDirectory), now))
	errs = append(errs, sweepRunEnvironments(filepath.Join(directory, runEnvironmentDirectory)))
	return errors.Join(errs...)
}

// liveHookRuntimeGeneration is the generation of a daemon whose process is
// alive, or "" when none is running.
func liveHookRuntimeGeneration(directory string) string {
	if lock, err := readHookRuntimeLock(filepath.Join(directory, hookRuntimeLockFile)); err == nil &&
		lock.Generation != "" && lock.PID > 0 && processIsAlive(lock.PID) {
		return lock.Generation
	}
	if state, err := readHookRuntimeState(filepath.Join(directory, hookRuntimeStateFile)); err == nil &&
		state.Generation != "" && state.PID > 0 && processIsAlive(state.PID) {
		return state.Generation
	}
	return ""
}

// sweepEventSpool removes session folders that are empty and have not changed
// for a while. os.Remove refuses a folder that holds anything, so undelivered
// events are never deleted, and a proxy that loses its empty folder to the
// sweep makes it again before its next write.
func sweepEventSpool(spool string, now time.Time) error {
	info, err := os.Lstat(spool)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return err
	}
	entries, err := os.ReadDir(spool)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !spoolSessionPattern.MatchString(entry.Name()) {
			continue
		}
		folderInfo, err := entry.Info()
		if err != nil || now.Sub(folderInfo.ModTime()) < aiSweepSpoolAge {
			continue
		}
		_ = os.Remove(filepath.Join(spool, entry.Name()))
	}
	_ = os.Remove(spool)
	return nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// removeAIRuntimeLeftovers is what phase ai disable removes once the hook
// daemon has stopped: the lifecycle log and the fixed lock files, which are
// only useful while Phase AI is enabled. The CA and the trust bundles stay.
func removeAIRuntimeLeftovers(directory string) error {
	logPath := filepath.Join(directory, lifecycleLogFile)
	return errors.Join(
		removeHeldLockFile(logPath+leaseLockSuffix, logPath, logPath+".1"),
		removeHeldLockFile(filepath.Join(directory, leaseRegistryName+leaseLockSuffix)),
		removeHeldLockFile(filepath.Join(directory, hookRuntimeLockFile+leaseLockSuffix)),
		removeHeldLockFile(filepath.Join(directory, hookSetupLockFile)),
	)
}

// sweepAIDirectoryQuietly runs the sweep where a failure must not stop the
// command that triggered it.
func sweepAIDirectoryQuietly(ctx context.Context) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	directory, err := hookRuntimeDir()
	if err != nil {
		return
	}
	_ = sweepAIDirectory(directory)
}
