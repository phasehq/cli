package aiproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/phasehq/cli/internal/agentapi"
)

const defaultEventSpoolBytes = int64(16 << 20)

// spoolEnvelope is one spooled event with the run that recorded it.
type spoolEnvelope struct {
	SchemaVersion int            `json:"schemaVersion"`
	Run           string         `json:"run"`
	Event         agentapi.Event `json:"event"`
}

type spoolRecord struct {
	path string
	size int64
}

// eventSpool keeps the events of one run of the proxy on disk until the
// Console has them. Each run has a folder of its own, named by its label.
type eventSpool struct {
	mu        sync.Mutex
	directory string
	run       string
	maxBytes  int64
	bytes     int64
	records   map[string]spoolRecord
}

func defaultEventSpoolDirectory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve event spool home: %w", err)
	}
	return filepath.Join(home, ".phase", "ai", "event-spool"), nil
}

func openEventSpool(baseDirectory, run string, maxBytes int64) (*eventSpool, error) {
	if strings.TrimSpace(run) == "" {
		return nil, errors.New("Agent event spool requires a run label")
	}
	if baseDirectory == "" {
		var err error
		baseDirectory, err = defaultEventSpoolDirectory()
		if err != nil {
			return nil, err
		}
	}
	if maxBytes <= 0 {
		maxBytes = defaultEventSpoolBytes
	}
	digest := sha256.Sum256([]byte(run))
	directory := filepath.Join(baseDirectory, hex.EncodeToString(digest[:16]))
	// The run's folder is created by the first event that needs spooling and
	// removed once the spool drains, so a run with nothing to spool leaves
	// nothing behind.
	spool := &eventSpool{directory: directory, run: run, maxBytes: maxBytes, records: make(map[string]spoolRecord)}
	if _, err := spool.loadLocked(); err != nil {
		return nil, err
	}
	return spool, nil
}

func (s *eventSpool) Persist(event agentapi.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[event.EventID]; ok {
		return nil
	}
	payload, err := json.Marshal(spoolEnvelope{SchemaVersion: agentapi.SchemaVersion, Run: s.run, Event: event})
	if err != nil {
		return fmt.Errorf("encode Agent audit event: %w", err)
	}
	payload = append(payload, '\n')
	if int64(len(payload)) > s.maxBytes-s.bytes || len(s.records) >= maxBufferedEvents {
		return errors.New("Agent denial/error audit spool is full; proxy stopped to preserve audit guarantees")
	}
	nameDigest := sha256.Sum256([]byte(event.EventID))
	destination := filepath.Join(s.directory, hex.EncodeToString(nameDigest[:])+".json")
	temporary, err := s.createTemporaryLocked()
	if err != nil {
		return fmt.Errorf("create Agent audit spool file: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err = temporary.Chmod(0o600); err == nil {
		_, err = temporary.Write(payload)
	}
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporaryName, destination)
	}
	if err == nil {
		err = os.Chmod(destination, 0o600)
	}
	if err == nil {
		err = syncDirectory(s.directory)
	}
	if err != nil {
		return fmt.Errorf("persist Agent denial/error audit event: %w", err)
	}
	s.records[event.EventID] = spoolRecord{path: destination, size: int64(len(payload))}
	s.bytes += int64(len(payload))
	return nil
}

// createTemporaryLocked creates the spool folder when needed. The sweep may
// remove an empty folder at any moment, so a create that finds the folder gone
// makes it again rather than failing the proxy.
func (s *eventSpool) createTemporaryLocked() (*os.File, error) {
	for attempt := 0; ; attempt++ {
		if err := os.MkdirAll(s.directory, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(s.directory, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		temporary, err := os.CreateTemp(s.directory, ".event-*")
		if err == nil || !errors.Is(err, os.ErrNotExist) || attempt == 2 {
			return temporary, err
		}
	}
}

// removeIfDrainedLocked deletes the run's folder once nothing is spooled.
// Remove refuses a folder that still holds anything.
func (s *eventSpool) removeIfDrainedLocked() {
	if len(s.records) == 0 {
		_ = os.Remove(s.directory)
	}
}

func (s *eventSpool) Load() ([]agentapi.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *eventSpool) loadLocked() ([]agentapi.Event, error) {
	entries, err := os.ReadDir(s.directory)
	if errors.Is(err, os.ErrNotExist) {
		s.records = make(map[string]spoolRecord)
		s.bytes = 0
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Agent event spool: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	records := make(map[string]spoolRecord)
	events := make([]agentapi.Event, 0, len(entries))
	var total int64
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".event-") {
			// A crash before rename leaves only a temporary file with no committed
			// event. It is safe to remove after startup.
			_ = os.Remove(filepath.Join(s.directory, entry.Name()))
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || entry.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("Agent event spool contains unexpected entry %q", entry.Name())
		}
		path := filepath.Join(s.directory, entry.Name())
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("inspect Agent event spool entry %q", entry.Name())
		}
		if info.Size() <= 0 || info.Size() > s.maxBytes-total {
			return nil, errors.New("Agent denial/error audit spool exceeds its bounded retention limit")
		}
		payload, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read Agent event spool entry: %w", err)
		}
		var envelope spoolEnvelope
		if err := json.Unmarshal(payload, &envelope); err != nil || envelope.SchemaVersion != agentapi.SchemaVersion || envelope.Run != s.run || envelope.Event.EventID == "" {
			return nil, fmt.Errorf("Agent event spool entry %q is invalid", entry.Name())
		}
		if _, duplicate := records[envelope.Event.EventID]; duplicate {
			return nil, errors.New("Agent event spool contains duplicate event IDs")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("secure Agent event spool entry: %w", err)
		}
		records[envelope.Event.EventID] = spoolRecord{path: path, size: info.Size()}
		total += info.Size()
		events = append(events, envelope.Event)
	}
	if len(records) > maxBufferedEvents {
		return nil, errors.New("Agent denial/error audit spool exceeds its event limit")
	}
	s.records = records
	s.bytes = total
	s.removeIfDrainedLocked()
	return events, nil
}

func (s *eventSpool) Acknowledge(events []agentapi.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, event := range events {
		record, ok := s.records[event.EventID]
		if !ok {
			continue
		}
		if err := os.Remove(record.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove delivered Agent audit event: %w", err)
		}
		delete(s.records, event.EventID)
		s.bytes -= record.size
		changed = true
	}
	if !changed {
		return nil
	}
	if len(s.records) == 0 {
		s.removeIfDrainedLocked()
		return nil
	}
	return syncDirectory(s.directory)
}

func syncDirectory(directory string) error {
	// Windows cannot flush a directory handle opened for reading (FlushFileBuffers
	// needs write access and NTFS has no directory-entry fsync); the renamed file
	// itself was already synced, which is the durability Windows offers.
	if runtime.GOOS == "windows" {
		return nil
	}
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}
