//go:build darwin

package helper

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The copy that is to be the helper is signed for the hardened runtime while it is
// still beside where it goes, and given to root only after that. Nothing is in place
// until the caller puts it there, and nothing is left behind when signing fails.
func TestTheCopyIsHardenedBeforeItIsInPlace(t *testing.T) {
	if codesignPath != "/usr/bin/codesign" {
		t.Fatalf("codesign is run as %q", codesignPath)
	}
	directory := t.TempDir()
	source := filepath.Join(directory, "phase")
	if err := os.WriteFile(source, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(directory, "installed")
	if err := os.Mkdir(installed, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(installed, "dev.phase.tunnel")
	if err := os.WriteFile(target, []byte("the helper that is running"), 0o755); err != nil {
		t.Fatal(err)
	}
	steps := filepath.Join(directory, "steps")
	// A stand-in for codesign: it says how it was run, and marks what it signed.
	fake := func(exit string) {
		t.Helper()
		script := "#!/bin/sh\necho \"signed $*\" >> " + steps + "\nfor last; do :; done\nprintf ', signed' >> \"$last\"\necho it failed >&2\nexit " + exit + "\n"
		path := filepath.Join(directory, "codesign-"+exit)
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		codesignPath = path
	}
	originalCodesign, originalOwnership := codesignPath, installOwnership
	t.Cleanup(func() { codesignPath, installOwnership = originalCodesign, originalOwnership })
	installOwnership = func(path string) error {
		file, err := os.OpenFile(steps, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = file.WriteString("given to root " + path + "\n")
		return err
	}

	fake("0")
	prepared, err := prepareExecutable(source, target)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(prepared) != installed || prepared == target {
		t.Fatalf("the copy was made at %s", prepared)
	}
	if content, _ := os.ReadFile(prepared); string(content) != "the program, signed" {
		t.Fatalf("the copy holds %q", content)
	}
	if content, _ := os.ReadFile(target); string(content) != "the helper that is running" {
		t.Fatalf("the helper in place was touched: %q", content)
	}
	want := "signed --force --sign - --options runtime --identifier dev.phase.tunnel " + prepared + "\ngiven to root " + prepared + "\n"
	if got, _ := os.ReadFile(steps); string(got) != want {
		t.Fatalf("the steps were\n%s\nwant\n%s", got, want)
	}
	if err := os.Remove(prepared); err != nil {
		t.Fatal(err)
	}

	// Signing fails: no copy is left, the helper in place is as it was, and the copy
	// was never given to root.
	if err := os.Remove(steps); err != nil {
		t.Fatal(err)
	}
	fake("1")
	prepared, err = prepareExecutable(source, target)
	if err == nil || prepared != "" || !strings.Contains(err.Error(), "protect the helper") || !strings.Contains(err.Error(), "it failed") {
		t.Fatalf("got %q, %v", prepared, err)
	}
	entries, _ := os.ReadDir(installed)
	if len(entries) != 1 || entries[0].Name() != "dev.phase.tunnel" {
		t.Fatalf("a copy that couldn't be signed was left behind: %v", entries)
	}
	if content, _ := os.ReadFile(target); string(content) != "the helper that is running" {
		t.Fatalf("the helper in place was touched: %q", content)
	}
	if got, _ := os.ReadFile(steps); strings.Contains(string(got), "given to root") {
		t.Fatalf("a copy that couldn't be signed was given to root: %s", got)
	}
}

// What harden does to a real program, as the kernel then runs it: hardened, where
// the program as it was built is not.
func TestAHardenedProgramRunsHardened(t *testing.T) {
	if _, err := os.Stat(codesignPath); err != nil {
		t.Skipf("no %s here", codesignPath)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, content, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := harden(program); err != nil {
		t.Skipf("programs can't be signed here: %v", err)
	}
	report := func(binary string) string {
		t.Helper()
		command := exec.Command(binary, "-test.run=^TestHelperPeerProcess$")
		command.Env = peerTestEnvironment(map[string]string{peerTestRole: "report"})
		output, err := command.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		return strings.TrimSpace(string(output))
	}
	if got := report(program); got != "hardened" {
		t.Fatalf("the signed copy runs %s", got)
	}
	if own, err := ownCode(); err == nil && !own.hardened() {
		if got := report(self); got != "not hardened" {
			t.Fatalf("the program as built runs %s", got)
		}
	}
}
