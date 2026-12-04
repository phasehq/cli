package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/phasehq/cli/internal/aiproxy"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// The environment of one phase ai run or phase ai exec. The command is started
// once and keeps the environment it was started with, while its proxy is
// started again whenever the Workflow's Connections change. Each start of the
// proxy writes its environment into a folder of this run's own, as the hook
// daemon writes env.sh and env.json, and the command is given the path of the
// shell file in PHASE_AI_RUN_ENVIRONMENT. A harness that loads a file before
// every shell command (Claude Code's loader, the OpenCode plugin) then gives
// later commands what the proxy holds now. The hook daemon's own files are a
// different session's and are never touched here.
const runEnvironmentDirectory = "run"

// runEnvironmentName is a run's folder: the PID of its phase process, which
// tells the sweep whether the run is still alive, and a random part.
var runEnvironmentName = regexp.MustCompile(`^([1-9][0-9]{0,9})-[0-9a-f]{16}$`)

type runEnvironment struct{ directory string }

// newRunEnvironment makes this run's folder, owner-only like the directory it
// is in.
func newRunEnvironment() (*runEnvironment, error) {
	root, err := hookRuntimeDir()
	if err != nil {
		return nil, err
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	directory := filepath.Join(root, runEnvironmentDirectory, strconv.Itoa(os.Getpid())+"-"+hex.EncodeToString(random))
	// A sweep may remove the empty parent between the two steps of MkdirAll;
	// the second try makes it again.
	if err := os.MkdirAll(directory, 0o700); err != nil {
		if err = os.MkdirAll(directory, 0o700); err != nil {
			return nil, err
		}
	}
	for _, path := range []string{filepath.Dir(directory), directory} {
		if err := os.Chmod(path, 0o700); err != nil {
			return nil, err
		}
	}
	return &runEnvironment{directory: directory}, nil
}

// path is the shell file the command is told about.
func (r *runEnvironment) path() string {
	return runtimeEnvironmentPath(r.directory)
}

// publish writes the environment of the start of the proxy that has just
// begun, with the hook daemon's renderer: decoys, adapter endpoints and
// unsets as they are now, and routing only while this process is alive. It
// never carries the hook daemon's marker, which would make a session take
// this run's environment for the daemon's.
func (r *runEnvironment) publish(plan phaseproxy.ProcessEnvironmentPlan) error {
	if _, marked := plan.Set[hookRuntimeMarker]; marked {
		plan.Set = maps.Clone(plan.Set)
		delete(plan.Set, hookRuntimeMarker)
	}
	content, err := renderRuntimeEnvironment(os.Getpid(), plan, true)
	if err != nil {
		return err
	}
	payload, err := renderRuntimeEnvironmentJSON(os.Getpid(), plan, true)
	if err != nil {
		return err
	}
	if err := writeOwnerOnlyBytes(r.path(), []byte(content)); err != nil {
		return err
	}
	return writeOwnerOnlyJSON(runtimeEnvironmentJSONPath(r.directory), payload)
}

// remove takes the folder away when the run ends. A command that outlives the
// run then loads nothing: its proxy is gone too.
func (r *runEnvironment) remove() {
	_ = os.RemoveAll(r.directory)
}

// sweepRunEnvironments removes the folders of runs whose phase process is
// gone. A run removes its own when it ends; one that was killed leaves it
// behind. Only the names a run writes are removed, and a folder only once it
// is empty.
func sweepRunEnvironments(runs string) error {
	info, err := os.Lstat(runs)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return err
	}
	entries, err := os.ReadDir(runs)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		match := runEnvironmentName.FindStringSubmatch(entry.Name())
		if match == nil || !entry.IsDir() {
			continue
		}
		if pid, err := strconv.Atoi(match[1]); err != nil || processIsAlive(pid) {
			continue
		}
		folder := filepath.Join(runs, entry.Name())
		files, err := os.ReadDir(folder)
		if err != nil {
			continue
		}
		for _, file := range files {
			name := file.Name()
			if file.Type().IsRegular() && (name == runtimeEnvironmentFile || name == runtimeEnvironmentJSONFile || strings.HasPrefix(name, ".phase-runtime-")) {
				_ = os.Remove(filepath.Join(folder, name))
			}
		}
		_ = os.Remove(folder)
	}
	_ = os.Remove(runs)
	return nil
}

// runAIRuntimeChild runs the command behind the proxy until the command ends.
// The proxy is given a file of this run's own to keep the command's current
// environment in. Without one the command still runs, and commands it starts
// later keep the environment it was started with.
func runAIRuntimeChild(ctx context.Context, runtimeInstance *airuntime.Runtime, engine airuntime.Engine, kind aiRuntimeChildKind, command []string) error {
	if proxy, ok := engine.(*aiproxy.Engine); ok {
		if environment, err := newRunEnvironment(); err == nil {
			defer environment.remove()
			proxy.RunEnvironmentFile = environment.path()
			started := proxy.OnStarted
			proxy.OnStarted = func(endpoints aiproxy.Endpoints) {
				// A file that could not be written leaves the one of the start
				// before it, or none. Neither stops the command.
				_ = environment.publish(endpoints.ProcessEnvironment)
				if started != nil {
					started(endpoints)
				}
			}
		}
	}
	if kind == aiRuntimeOneOffChild {
		return runtimeInstance.Exec(ctx, engine, command)
	}
	return runtimeInstance.Run(ctx, engine, command)
}
