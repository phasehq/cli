//go:build linux

package cmd

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// The tests of what phase up says were written with the Mac's words, and check the
// sentences around them. They run here with those words, and the one below checks
// the words this system is given instead.
func init() {
	upWords = upWordsFor("darwin")
	upCmd.Long = upLong(upWords)
	// The same goes for the rule that phase up needs a keystore: it is the rule
	// where programs trust the certificate authority through a trust store.
	tunnelTrustSystem = "darwin"
}

// On Linux a machine with no keystore is the common one, and phase up carries on
// there: the key stays in the engine's memory, nothing is made in this process,
// and the cost is said.
func TestOnLinuxPhaseUpCarriesOnWithoutAKeystore(t *testing.T) {
	original, originalStore := tunnelTrustSystem, aiCAStore
	tunnelTrustSystem = "linux"
	aiCAStore.Directory, aiCAStore.Keyring = t.TempDir(), unreachableKeyring{}
	t.Cleanup(func() { tunnelTrustSystem, aiCAStore = original, originalStore })
	var out strings.Builder
	if err := ensureTunnelCATrust(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "never written to disk") || !strings.Contains(out.String(), "restart your AI tools") {
		t.Fatalf("%q", out.String())
	}
	if entries, _ := os.ReadDir(aiCAStore.Directory); len(entries) != 0 {
		t.Fatalf("a certificate authority was made here, though the engine makes its own: %v", entries)
	}
}

type unreachableKeyring struct{}

func (unreachableKeyring) Get(string, string) (string, error) { return "", errors.New("no keystore") }
func (unreachableKeyring) Set(string, string, string) error   { return errors.New("no keystore") }

func TestOffTheMacPhaseUpDoesNotSpeakOfAMac(t *testing.T) {
	words := upWordsFor("linux")
	for _, said := range []string{words.machine, words.passwordNotice, words.installed, words.removing, words.unfound, words.unfoundExample, upLong(words)} {
		if strings.Contains(said, "Mac") || strings.Contains(said, "macOS") {
			t.Errorf("%q", said)
		}
	}
	if words.machine == "" || words.passwordNotice == "" || words.installed == "" || words.removing == "" || words.unfound == "" {
		t.Errorf("a sentence has nothing to say: %+v", words)
	}
	mac := upWordsFor("darwin")
	if mac.machine != "this Mac" || mac.passwordNotice != "macOS will ask for your password now." {
		t.Errorf("the Mac's own words changed: %+v", mac)
	}
}
