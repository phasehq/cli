//go:build linux

package engine

import "testing"

// The test of the rule that an engine needs a keystore is about the systems where
// programs trust the certificate authority through a trust store. It runs here
// too, with the rule switched on as it is there.
func init() { memoryAuthorityServes = false }

// Linux has no trust store of the user's own to put the certificate authority in,
// so one whose key is only in memory serves there, and nowhere else.
func TestOnlyLinuxServesWithAnAuthorityKeptInMemory(t *testing.T) {
	for system, want := range map[string]bool{"linux": true, "darwin": false, "windows": false} {
		if got := memoryAuthorityServesOn(system); got != want {
			t.Errorf("%s: %v", system, got)
		}
	}
}
