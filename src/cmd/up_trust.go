package cmd

import (
	"fmt"
	"io"

	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// ensureTunnelCATrustLinux prepares Phase's certificate authority on Linux, where
// two things differ from a Mac.
//
// There is no trust store of the user's own that most programs read. Tools trust
// the certificate authority through their own settings, which phase ai enable
// writes, and the system's store, which every user and service on the machine
// trusts, is never changed here.
//
// And many machines have no keystore to keep the key in. The key is never written
// to disk, so there it lives in the engine's memory, and a new engine has a new
// certificate authority. That is said, because a tool that was running when the
// engine restarted refuses the new one until it is restarted too.
func ensureTunnelCATrustLinux(out io.Writer) error {
	if !aiCAStore.KeystoreAvailable() {
		fmt.Fprintln(out, "   There is no system keystore here, so the key of Phase's certificate authority is kept in the engine's")
		fmt.Fprintln(out, "   memory and never written to disk. A new engine has a new certificate authority: restart your AI tools")
		fmt.Fprintln(out, "   after the engine restarts, or they refuse it.")
		fmt.Fprintln(out, "   Tools trust it through their own settings, which phase ai enable writes. The system's trust store isn't changed.")
		return nil
	}
	_, paths, err := aiCAStore.Ensure()
	if err != nil {
		return fmt.Errorf("prepare Phase's certificate authority: %w", err)
	}
	if paths.MemoryOnly {
		// The keystore answered, but wouldn't keep the key.
		fmt.Fprintln(out, "   The system keystore wouldn't keep the key of Phase's certificate authority, so it is kept in the engine's")
		fmt.Fprintln(out, "   memory. Restart your AI tools after the engine restarts, or they refuse the new one.")
		return nil
	}
	fmt.Fprintf(out, "   ✅ Phase's certificate authority is ready (%s).\n", paths.Bundle)
	// Chromium-based programs read the user's own NSS database. Its tool isn't
	// installed on most machines, and nothing else depends on it.
	if phaseproxy.UserCATrustAvailability("linux") == nil {
		if result, err := phaseproxy.TrustCAForCurrentUser(paths.Certificate); err == nil {
			fmt.Fprintf(out, "   ✅ Trusted it in the %s.\n", result.Store)
		}
	}
	fmt.Fprintln(out, "   Tools trust it through their own settings, which phase ai enable writes. The system's trust store isn't changed.")
	return nil
}
