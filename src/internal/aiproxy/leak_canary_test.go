package aiproxy

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/pkg/censor"
)

// The Phase canary is a fixed value that is no secret. A person sends it
// through an AI tool to see that its model traffic is read: the proxy replaces
// it with a placeholder that ends in a code of its own, says so in its status,
// and reports no leak.

func canaryPlaceholder(rig *leakRig) string {
	return "ph:phase_interceptor_working:" + strconv.Itoa(rig.guard.index.Code())
}

func (r *leakRig) shippedCount() int {
	time.Sleep(30 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.shipped)
}

func TestThePhaseCanaryIsReplacedAndStatusSaysSoWithNoLeakReported(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	if seen := rig.guard.status().Canary; seen != nil {
		t.Fatalf("status names a canary before one was sent: %+v", seen)
	}
	original := anthropicBody(censor.CanaryPrompt())
	began := time.Now().Add(-time.Second)
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")

	want := bytes.Replace(original, []byte(censor.Canary()), []byte(canaryPlaceholder(rig)), 1)
	if received := rig.lastReceived(); !bytes.Equal(received.body, want) {
		t.Fatalf("the provider was sent\n%s\nwant\n%s", received.body, want)
	}
	seen := rig.guard.status().Canary
	if seen == nil {
		t.Fatal("status does not say the canary was replaced")
	}
	if seen.Code != strconv.Itoa(rig.guard.index.Code()) || seen.Host != "api.anthropic.com" || seen.Tool != "claude" || seen.SeenAt.Before(began) {
		t.Fatalf("status canary = %+v", seen)
	}
	if shipped := rig.shippedCount(); shipped != 0 {
		t.Fatalf("the canary was reported as a leak: %d events", shipped)
	}
	// What the model's answer is checked against is in no event and no log line
	// before this: the same request again tells the same code.
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")
	if again := rig.guard.status().Canary; again == nil || again.Code != seen.Code {
		t.Fatalf("a second request told another code: %+v", again)
	}
}

func TestALeakBesideThePhaseCanaryIsReportedWithoutIt(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	original := anthropicBody(censor.CanaryPrompt() + " and STRIPE_KEY=" + leakSecretOne)
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")

	received := string(rig.lastReceived().body)
	if strings.Contains(received, censor.Canary()) || strings.Contains(received, leakSecretOne) || !strings.Contains(received, canaryPlaceholder(rig)) {
		t.Fatalf("the provider was sent %s", received)
	}
	event := rig.leakEvents(1)[0]
	if event.Detail["placeholders"] != "ph:secret:stripe" || event.Detail["inventoryHits"] != float64(1) {
		t.Fatalf("event detail: %+v", event.Detail)
	}
	if shipped := string(rig.shippedPayloads()); strings.Contains(shipped, "phase_interceptor_working") || strings.Contains(shipped, censor.Canary()) {
		t.Fatalf("an event names the canary: %s", shipped)
	}
	if rig.guard.status().Canary == nil {
		t.Fatal("status does not say the canary was replaced")
	}
}

func TestThePhaseCanaryInObserveModeGoesOnAsItCameAndStatusSaysNothing(t *testing.T) {
	rig := newLeakRig(t, leakModeObserve)
	original := anthropicBody(censor.CanaryPrompt())
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")
	if received := rig.lastReceived(); !bytes.Equal(received.body, original) {
		t.Fatal("observe mode changed the body")
	}
	if seen := rig.guard.status().Canary; seen != nil {
		t.Fatalf("status says the canary was replaced when nothing was: %+v", seen)
	}
	if shipped := rig.shippedCount(); shipped != 0 {
		t.Fatalf("the canary was reported as a leak: %d events", shipped)
	}
}
