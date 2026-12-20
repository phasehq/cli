package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
)

// refreshNoticeWindow bounds how long after a recycle the hook keeps telling
// the Agent that its proxy session was refreshed.
const refreshNoticeWindow = 3 * time.Minute

// lastSessionRefresh reads the tail of the lifecycle log and returns when
// the running daemon last started its proxy again and why: "environment_changed"
// when the Workflow's Connections or credentials changed in the Console, the
// only reason there is; empty when the log does not say. A zero time means no
// recycle within the window, a daemon restart since, or an unreadable log.
func lastSessionRefresh(directory string, now time.Time, window time.Duration) (time.Time, string) {
	file, err := os.Open(filepath.Join(directory, lifecycleLogFile))
	if err != nil {
		return time.Time{}, ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return time.Time{}, ""
	}
	const tail = 64 << 10
	offset := int64(0)
	if info.Size() > tail {
		offset = info.Size() - tail
	}
	payload, err := io.ReadAll(io.NewSectionReader(file, offset, info.Size()-offset))
	if err != nil {
		return time.Time{}, ""
	}
	lines := bytes.Split(payload, []byte("\n"))
	for index := len(lines) - 1; index >= 0; index-- {
		var record lifecycleRecord
		if json.Unmarshal(bytes.TrimSpace(lines[index]), &record) != nil {
			continue
		}
		switch record.Event {
		case "daemon_started", "daemon_stopped", "startup_failed":
			return time.Time{}, ""
		case "session_ready":
			if record.Reason != "recycled" || now.Sub(record.Time) > window || record.Time.After(now.Add(time.Minute)) {
				return time.Time{}, ""
			}
			// The recycle that this ready ends, past any retries it took.
			reason := ""
			for back := index - 1; back >= 0; back-- {
				var previous lifecycleRecord
				if json.Unmarshal(bytes.TrimSpace(lines[back]), &previous) != nil ||
					previous.Event == "session_retry" || previous.Event == "daemon_rejected" {
					continue
				}
				if previous.Event == "session_recycle" {
					reason = previous.Reason
				}
				break
			}
			return record.Time, reason
		}
	}
	return time.Time{}, ""
}

// sessionRefreshNotice phrases a recent recycle for the Agent.
func sessionRefreshNotice(refreshedAt time.Time, reason string) string {
	if refreshedAt.IsZero() {
		return ""
	}
	when := refreshedAt.UTC().Format("15:04:05Z")
	if reason == "environment_changed" {
		return " The proxy session was refreshed at " + when + " because this Workflow's Connections or credentials changed in the Console: retry a Phase-managed command that failed around then as is; processes started earlier keep working."
	}
	return " The proxy session was refreshed at " + when + "; processes started earlier keep working."
}

var errRuntimeAuthenticationRequired = errors.New("Phase AI authentication is invalid or no longer active")

type lifecycleRecord struct {
	Time   time.Time `json:"time"`
	Event  string    `json:"event"`
	Reason string    `json:"reason,omitempty"`
}

func validLifecycleRecord(event, reason string) bool {
	switch event {
	case "daemon_started", "session_ready":
		return reason == "" || reason == "initial" || reason == "recycled"
	case "daemon_rejected":
		return reason == "ownership"
	case "session_recycle":
		return reason == "environment_changed"
	case "session_retry":
		return reason == "backend_unavailable"
	case "startup_failed":
		return reason == "authentication" || reason == "no_agent" || reason == "console_without_agents" ||
			reason == "fingerprint" || reason == "runtime" || reason == "state_publish"
	case "daemon_stopped":
		return reason == "shutdown" || reason == "fatal"
	default:
		return false
	}
}

// appendLifecycleEvent writes only allowlisted, non-sensitive lifecycle
// codes. It deliberately never accepts an error string, identifier, path,
// fingerprint, session value, or proxy URL. Diagnostics are best effort and
// cannot block the credential boundary from starting or stopping.
func appendLifecycleEvent(directory, event, reason string) {
	if !validLifecycleRecord(event, reason) {
		return
	}
	payload, err := json.Marshal(lifecycleRecord{
		Time: time.Now().UTC(), Event: event, Reason: reason,
	})
	if err != nil {
		return
	}
	payload = append(payload, '\n')
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	path := filepath.Join(directory, lifecycleLogFile)
	_ = withLeaseMutationLock(ctx, path, func() error {
		if info, statErr := os.Lstat(path); statErr == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("Phase AI lifecycle log must be a regular non-symlink file")
			}
			if info.Size()+int64(len(payload)) > lifecycleLogMaxBytes {
				rotated := path + ".1"
				if rotatedInfo, rotatedErr := os.Lstat(rotated); rotatedErr == nil {
					if !rotatedInfo.Mode().IsRegular() || rotatedInfo.Mode()&os.ModeSymlink != 0 {
						return errors.New("Phase AI rotated lifecycle log must be a regular non-symlink file")
					}
					if err := os.Remove(rotated); err != nil {
						return err
					}
				} else if !errors.Is(rotatedErr, os.ErrNotExist) {
					return rotatedErr
				}
				if err := os.Rename(path, rotated); err != nil {
					return err
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		file, err := openRuntimeEnvironmentFile(path)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := file.Chmod(0o600); err != nil {
			return err
		}
		if _, err := file.Write(payload); err != nil {
			return err
		}
		return file.Sync()
	})
}

func writeHookRuntimeFailure(path, generation, reason string) {
	if !validLifecycleRecord("startup_failed", reason) {
		reason = "runtime"
	}
	_ = writeOwnerOnlyJSON(path, hookRuntimeFailure{Generation: generation, Reason: reason})
}

func hookRuntimeFailureMessage(reason string) string {
	switch reason {
	case "authentication":
		return errRuntimeAuthenticationRequired.Error()
	case "fingerprint":
		return "Phase AI runtime identity could not be verified"
	case "state_publish":
		return "Phase AI runtime state could not be published"
	default:
		return "Phase AI runtime could not start"
	}
}

func hookRuntimeFailureError(reason string) error {
	switch reason {
	case "authentication":
		return errRuntimeAuthenticationRequired
	case "no_agent":
		return airuntime.ErrNoAgent
	case "console_without_agents":
		return agentapi.ErrConsoleWithoutAgents
	}
	return errors.New(hookRuntimeFailureMessage(reason))
}

// hookFailureReason names a failed start that only a person can fix, or "".
func hookFailureReason(err error) string {
	switch {
	case errors.Is(err, errRuntimeAuthenticationRequired), errors.Is(err, airuntime.ErrAuthenticationRequired):
		return "authentication"
	case errors.Is(err, airuntime.ErrNoAgent):
		return "no_agent"
	case errors.Is(err, agentapi.ErrConsoleWithoutAgents):
		return "console_without_agents"
	}
	return ""
}
