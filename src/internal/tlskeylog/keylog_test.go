package tlskeylog

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/phasehq/cli/pkg/version"
)

func reset() {
	once = sync.Once{}
	writer = nil
}

func TestTheKeyLogIsOffUnlessAskedForInADevelopmentBuild(t *testing.T) {
	saved := version.Version
	t.Cleanup(func() { version.Version = saved; reset() })
	path := filepath.Join(t.TempDir(), "keys.log")

	// Nothing asked for.
	reset()
	t.Setenv(EnvironmentKey, "")
	version.Version = "dev+gabcdef123456"
	if Writer() != nil {
		t.Fatal("a key log with no path set")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a file appeared with no path set")
	}

	// Asked for, but a released build.
	reset()
	t.Setenv(EnvironmentKey, path)
	version.Version = "2.4.1"
	if Writer() != nil {
		t.Fatal("a released build wrote a key log")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a released build created the key log file")
	}

	// Asked for in a development build: one file, owner-only, appended to.
	reset()
	version.Version = "dev+gabcdef123456"
	first := Writer()
	if first == nil {
		t.Fatal("no key log in a development build")
	}
	// Windows removes no file that is still open.
	t.Cleanup(func() { _ = first.(io.Closer).Close() })
	if Writer() != first {
		t.Fatal("the writer is not opened once")
	}
	if _, err := first.Write([]byte("CLIENT_RANDOM 00 11\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("key log mode %v", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), "CLIENT_RANDOM 00 11") {
		t.Fatalf("key log holds %q", data)
	}
}
