package aiproxy

import (
	"strings"
	"testing"

	"github.com/phasehq/cli/pkg/censor"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// A rule file without every one of Phase's own token rules does not start the
// proxy: those rules run on every path of an inspected host.
func TestAFileWithoutAPhaseTokenRuleDoesNotStartTheProxy(t *testing.T) {
	rules, err := censor.ParseRules([]byte("rules:\n  - id: phase-service-token\n    regex: '\\bpss_service:v\\d+:[0-9a-f]{64}'\n  - id: acme-token\n    regex: '\\bacme_[a-z0-9]{24}\\b'\n"))
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := phaseproxy.MemoryInventory()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newLeakGuardWithInventory(leakModeCensor, rules, inventory, leakTestIdentity); err == nil || !strings.Contains(err.Error(), "phase-") {
		t.Fatalf("the guard started without Phase's token rules: %v", err)
	}
}

// The shipped rule file holds every one of Phase's token rules.
func TestTheShippedRulesHoldPhasesTokenRules(t *testing.T) {
	guard := newTestLeakGuard(t, leakModeCensor)
	if guard.limitedRules.Len() != len(phaseTokenRules) {
		t.Fatalf("%d of Phase's token rules run on every path, want %d", guard.limitedRules.Len(), len(phaseTokenRules))
	}
}
