// Package tlskeylog lets a development build of the proxy write the session
// keys of its own outbound TLS connections to a file, in the NSS key log
// format curl, Chrome and Node use for SSLKEYLOGFILE.
//
// It exists for one purpose: a leak oracle that sits outside Phase. A packet
// capture of what leaves the machine can be decrypted with these keys and
// searched for secret values, so Phase is judged by something other than its
// own logs. Nothing in Phase reads the file.
//
// It is off unless both hold: PHASE_AI_TLS_KEYLOG names the file, and this is
// a development build (a version that starts with "dev"). A released build
// never writes keys, whatever its environment says.
package tlskeylog

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/phasehq/cli/pkg/version"
)

// EnvironmentKey names the file the keys go to.
const EnvironmentKey = "PHASE_AI_TLS_KEYLOG"

var (
	once   sync.Once
	writer io.Writer
)

// Writer is the key log to give a tls.Config, or nil when there is none. The
// file is opened once, for appending, readable by its owner only; a path that
// can't be opened leaves the log off and says so on stderr.
func Writer() io.Writer {
	once.Do(func() {
		path := strings.TrimSpace(os.Getenv(EnvironmentKey))
		if path == "" || !strings.HasPrefix(version.Version, "dev") {
			return
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "TLS key log not written: %v\n", err)
			return
		}
		fmt.Fprintf(os.Stderr, "TLS key log: the session keys of this process's outbound TLS connections are written to %s\n", path)
		writer = file
	})
	return writer
}
