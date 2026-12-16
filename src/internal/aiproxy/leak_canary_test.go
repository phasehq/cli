package aiproxy

import (
	"bytes"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/pkg/censor"
)

// The Phase canary is a fixed value that is no secret. A person sends it
// through an AI tool to see that its model traffic is read: the proxy replaces
// it with a placeholder that ends in a code of its own, says so in its status
// and in an event of its own, and reports no leak. The formats canary is the
// same, for the known credential formats.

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
	// The one event is the canary's, which tells what the model's answer is
	// checked against nowhere.
	assertCanaryEvent(t, rig.leakEvents(1)[0], "phase_interceptor_working")
	if shipped := string(rig.shippedPayloads()); strings.Contains(shipped, strconv.Itoa(rig.guard.index.Code())) || strings.Contains(shipped, censor.Canary()) {
		t.Fatalf("an event tells the canary or its code: %s", shipped)
	}
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")
	if again := rig.guard.status().Canary; again == nil || again.Code != seen.Code {
		t.Fatalf("a second request told another code: %+v", again)
	}
	if shipped := rig.shippedCount(); shipped != 1 {
		t.Fatalf("the canary sent again was reported again: %d events", shipped)
	}
}

// assertCanaryEvent checks the canary event's whole shape: what it names is
// the canaries' labels and how the connection came, and nothing of a leak.
func assertCanaryEvent(t *testing.T, event agentapi.Event, labels string) {
	t.Helper()
	if event.EventType != leakEventType || event.ProxyDecision != "allow" || event.Outcome != outcomeCanary || event.Reason != leakReasonCanary {
		t.Fatalf("canary event = %+v", event)
	}
	want := map[string]any{"mode": leakModeCensor, "harness": "claude", "capture": CaptureProxy, "labels": labels}
	if len(event.Detail) != len(want) {
		t.Fatalf("canary event detail = %+v, want %+v", event.Detail, want)
	}
	for key, value := range want {
		if event.Detail[key] != value {
			t.Fatalf("canary event detail = %+v, want %+v", event.Detail, want)
		}
	}
}

func TestALeakBesideThePhaseCanaryIsReportedWithoutIt(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	original := anthropicBody(censor.CanaryPrompt() + " and STRIPE_KEY=" + leakSecretOne + " and " + censor.FormatCanary())
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", original, "")

	received := string(rig.lastReceived().body)
	if strings.Contains(received, censor.Canary()) || strings.Contains(received, censor.FormatCanary()) || strings.Contains(received, leakSecretOne) || !strings.Contains(received, canaryPlaceholder(rig)) {
		t.Fatalf("the provider was sent %s", received)
	}
	events := rig.leakEvents(2)
	if len(events) != 2 {
		t.Fatalf("%d events, want the request's and the canaries'", len(events))
	}
	leak := events[0]
	if leak.Outcome != outcomeCensored || leak.Detail["placeholders"] != "ph:secret:stripe" || leak.Detail["inventoryHits"] != float64(1) ||
		leak.Detail["placeholderCount"] != float64(1) || leak.Detail["replacedCount"] != float64(1) || leak.Detail["labels"] != nil {
		t.Fatalf("event detail: %+v", leak.Detail)
	}
	assertCanaryEvent(t, events[1], "phase_formats_working,phase_interceptor_working")
	if rig.guard.status().Canary == nil {
		t.Fatal("status does not say the canary was replaced")
	}
}

// Each canary is reported once for its tool and host, then at most once a
// minute, whichever other canary is sent beside it.
func TestEachCanaryIsReportedOnceAMinute(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	now := time.Now()
	var clockMu sync.Mutex
	rig.guard.unread.now = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
	send := func(text string) {
		postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", anthropicBody(text), "")
	}
	send(censor.CanaryPrompt())
	assertCanaryEvent(t, rig.leakEvents(1)[0], "phase_interceptor_working")
	send(censor.CanaryPrompt() + " " + censor.FormatCanary())
	assertCanaryEvent(t, rig.leakEvents(2)[1], "phase_formats_working")
	send(censor.CanaryPrompt() + " " + censor.FormatCanary())
	if shipped := rig.shippedCount(); shipped != 2 {
		t.Fatalf("canaries reported again within the minute: %d events", shipped)
	}
	clockMu.Lock()
	now = now.Add(unreadPeriod)
	clockMu.Unlock()
	send(censor.CanaryPrompt() + " " + censor.FormatCanary())
	assertCanaryEvent(t, rig.leakEvents(3)[2], "phase_formats_working,phase_interceptor_working")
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
