package aiproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
)

// unknownGrant is the grant of the events refusingConsole never takes.
const unknownGrant = "grant-the-console-cannot-find"

// refusingConsole is a Console that refuses a batch holding an event under
// unknownGrant, as the Console does: the whole batch, with a 404 that names
// the positions of those events. It reports the IDs it took, and how many
// batches it was sent.
func refusingConsole(t *testing.T) (client *agentapi.Client, taken func() []string, batches func() int) {
	t.Helper()
	var mu sync.Mutex
	var ids []string
	count := 0
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var batch agentapi.EventBatch
		if err := json.NewDecoder(request.Body).Decode(&batch); err != nil {
			t.Errorf("decode event batch: %v", err)
		}
		var refused []int
		for index, event := range batch.Events {
			if event.GrantID == unknownGrant {
				refused = append(refused, index)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		count++
		if len(refused) > 0 {
			details, _ := json.Marshal(map[string]any{"eventIndexes": refused})
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error":{"code":"agent_event_grant_not_found","message":"An event references a grant outside this Agent Workflow.","retryable":false,"details":%s}}`, details)
			return
		}
		for _, event := range batch.Events {
			ids = append(ids, event.EventID)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	t.Cleanup(console.Close)
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(ids)
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return count
		}
}

func refusedDenial(id, grant, host string) agentapi.Event {
	return agentapi.Event{
		EventID: id, CreatedAt: time.Now().UTC(), GrantID: grant, EventType: "request", Protocol: "http",
		Method: http.MethodDelete, Host: host, Port: 443, StatusCode: http.StatusForbidden,
		ProxyDecision: "block", Outcome: "denied", Reason: codeAccessPolicyBlocked,
	}
}

// The Console refuses a whole batch for one event it will never take. That
// event is given up, on the disk too, and the events sent with it and after it
// are recorded: one event never holds back every refusal that follows it.
func TestAnEventTheConsoleWillNeverTakeDoesNotHoldBackTheRest(t *testing.T) {
	client, taken, batches := refusingConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "refused-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	// Nothing is sent until the test asks: the three events leave as one batch.
	buffer, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Stop()
	first := []agentapi.Event{
		refusedDenial("event-before", "grant-1", "before.example.test"),
		refusedDenial("event-never-taken", unknownGrant, "deleted.example.test"),
		refusedDenial("event-after", "grant-1", "after.example.test"),
	}
	for _, event := range first {
		if got := buffer.Emit(event); got != event.EventID {
			t.Fatalf("event %s was handed %q", event.EventID, got)
		}
	}
	if spooled := spoolJSONFiles(t, spoolDirectory); len(spooled) != 3 {
		t.Fatalf("spooled refusals = %v, want all three", spooled)
	}
	if !buffer.flushWithContext(t.Context(), first) {
		t.Fatal("the batch was not sent, though the Console named the one event it refuses")
	}
	if got := taken(); !slices.Equal(got, []string{"event-before", "event-after"}) {
		t.Fatalf("the Console took %v, want the two events it can record", got)
	}
	// One refusal, then the rest of the batch.
	if got := batches(); got != 2 {
		t.Fatalf("the Console was sent %d batches, want 2", got)
	}
	if spooled := spoolJSONFiles(t, spoolDirectory); len(spooled) != 0 {
		t.Fatalf("spool after the batch = %v, want nothing left to send again", spooled)
	}
	// No row stands for the event given up, so the next call of its kind is
	// recorded, not counted against it.
	again := refusedDenial("event-of-its-kind", unknownGrant, "deleted.example.test")
	if got := buffer.Emit(again); got != "event-of-its-kind" {
		t.Fatalf("the call after the event given up was handed %q", got)
	}
	// A batch that is nothing but such events is sent once and given up whole.
	if !buffer.flushWithContext(t.Context(), []agentapi.Event{again}) {
		t.Fatal("a batch of one refused event was left to be sent again")
	}
	if got := batches(); got != 3 {
		t.Fatalf("the Console was sent %d batches, want 3", got)
	}
	if spooled := spoolJSONFiles(t, spoolDirectory); len(spooled) != 0 {
		t.Fatalf("spool at the end = %v", spooled)
	}
}

// The same, as the proxy runs: events queued behind one the Console refuses
// reach it on the next ticks, and so do later ones.
func TestEventsQueuedBehindARefusedOneReachTheConsole(t *testing.T) {
	client, taken, _ := refusingConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "queued-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	buffer, err := newEventBuffer(state, 10*time.Millisecond, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	buffer.Emit(refusedDenial("event-never-taken", unknownGrant, "deleted.example.test"))
	want := []string{"event-later-1", "event-later-2", "event-later-3"}
	for index, id := range want {
		buffer.Emit(refusedDenial(id, "grant-1", fmt.Sprintf("later-%d.example.test", index)))
	}
	all := func() bool {
		got := taken()
		return slices.Contains(got, want[0]) && slices.Contains(got, want[1]) && slices.Contains(got, want[2])
	}
	for deadline := time.Now().Add(5 * time.Second); !all() && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if err := buffer.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	// An event read from the disk and from the queue is sent twice; the
	// Console keeps one by its ID.
	got := taken()
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the Console took %v, want %v", got, want)
	}
}

// Only a refusal that is final, and that names events of the batch that was
// sent, gives any event up. Anything else keeps the whole batch to send again.
func TestOnlyAFinalRefusalThatNamesEventsGivesThemUp(t *testing.T) {
	batch := []agentapi.Event{{EventID: "event-0"}, {EventID: "event-1"}, {EventID: "event-2"}}
	ids := func(events []agentapi.Event) []string {
		result := []string{}
		for _, event := range events {
			result = append(result, event.EventID)
		}
		return result
	}
	refusal := func(status int, retryable bool, indexes ...int) error {
		return &agentapi.Error{Code: "refused", StatusCode: status, Retryable: retryable, EventIndexes: indexes}
	}
	for _, test := range []struct {
		name          string
		err           error
		kept, refused []string
	}{
		{name: "a grant the Console cannot find", err: refusal(http.StatusNotFound, false, 1),
			kept: []string{"event-0", "event-2"}, refused: []string{"event-1"}},
		{name: "a malformed event", err: refusal(http.StatusBadRequest, false, 0),
			kept: []string{"event-1", "event-2"}, refused: []string{"event-0"}},
		{name: "every event", err: refusal(http.StatusNotFound, false, 0, 1, 2),
			kept: []string{}, refused: []string{"event-0", "event-1", "event-2"}},
		{name: "an event named twice", err: refusal(http.StatusNotFound, false, 2, 2),
			kept: []string{"event-0", "event-1"}, refused: []string{"event-2"}},
		{name: "wrapped", err: fmt.Errorf("ship events: %w", refusal(http.StatusNotFound, false, 1)),
			kept: []string{"event-0", "event-2"}, refused: []string{"event-1"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			kept, refused := splitRefusedEvents(batch, test.err)
			if !reflect.DeepEqual(ids(kept), test.kept) || !reflect.DeepEqual(ids(refused), test.refused) {
				t.Fatalf("kept %v and gave up %v, want %v and %v", ids(kept), ids(refused), test.kept, test.refused)
			}
		})
	}
	for name, err := range map[string]error{
		"the Console could not be reached":      errors.New("dial tcp: connection refused"),
		"a refusal that names no event":         refusal(http.StatusNotFound, false),
		"a refusal the Console calls retryable": refusal(http.StatusNotFound, true, 1),
		"the Console failing":                   refusal(http.StatusInternalServerError, false, 1),
		"the Console unavailable":               refusal(http.StatusServiceUnavailable, false, 1),
		"a token the Console does not accept":   refusal(http.StatusUnauthorized, false, 1),
		"a caller the Console does not allow":   refusal(http.StatusForbidden, false, 1),
		"a request that timed out":              refusal(http.StatusRequestTimeout, false, 1),
		"too many requests":                     refusal(http.StatusTooManyRequests, false, 1),
		"a position past the end of the batch":  refusal(http.StatusNotFound, false, 1, 3),
		"an answer that is not an error status": refusal(http.StatusAccepted, false, 1),
	} {
		t.Run(name, func(t *testing.T) {
			kept, refused := splitRefusedEvents(batch, err)
			if len(refused) != 0 || !reflect.DeepEqual(ids(kept), ids(batch)) {
				t.Fatalf("kept %v and gave up %v, want the whole batch kept", ids(kept), ids(refused))
			}
		})
	}
}

// A refusal the Console may take back later gives nothing up: the batch stays
// on the disk and is sent again whole.
func TestARefusalThatMayPassKeepsEveryEvent(t *testing.T) {
	var mu sync.Mutex
	unavailable := true
	var taken []string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var batch agentapi.EventBatch
		_ = json.NewDecoder(request.Body).Decode(&batch)
		mu.Lock()
		defer mu.Unlock()
		if unavailable {
			// It names an event, and says the batch may be sent again.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"temporary","message":"retry","retryable":true,"details":{"eventIndexes":[0]}}}`))
			return
		}
		for _, event := range batch.Events {
			taken = append(taken, event.EventID)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "retry-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	buffer, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Stop()
	batch := []agentapi.Event{
		refusedDenial("event-kept-1", "grant-1", "one.example.test"),
		refusedDenial("event-kept-2", "grant-1", "two.example.test"),
	}
	for _, event := range batch {
		buffer.Emit(event)
	}
	if buffer.flushWithContext(t.Context(), batch) {
		t.Fatal("a batch the Console could not take yet was treated as sent")
	}
	if spooled := spoolJSONFiles(t, spoolDirectory); len(spooled) != 2 {
		t.Fatalf("spool after a refusal that may pass = %v, want both events", spooled)
	}
	mu.Lock()
	unavailable = false
	mu.Unlock()
	if !buffer.flushWithContext(t.Context(), batch) {
		t.Fatal("the batch was not sent once the Console took it")
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(taken, []string{"event-kept-1", "event-kept-2"}) {
		t.Fatalf("the Console took %v, want both events", taken)
	}
}

// Two calls stopped by different rules are different kinds of call: a block by
// one rule is not hidden behind a block by another that was recorded a moment
// before. The same rule on another path is still only counted.
func TestABlockByAnotherRuleIsRecordedOnItsOwn(t *testing.T) {
	buffer, _, shipped := repeatBuffer(t)
	block := func(id, path string, rule any) string {
		return buffer.Emit(agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
			Method: http.MethodDelete, Host: "api.example.test", Port: 443, Path: path, StatusCode: http.StatusForbidden,
			ProxyDecision: "block", Outcome: "denied", Reason: codeAccessPolicyBlocked,
			Detail: map[string]any{"connectionId": "connection-1", "class": "delete", "method": "DELETE", "path": path, "rule": rule},
		})
	}
	byClass := agentapi.PolicyRule{Class: "delete", Effect: "block"}
	byPath := agentapi.PolicyRule{Match: &agentapi.PolicyMatch{Methods: []string{"DELETE"}, Path: "/v1/branches/main"}, Effect: "block"}
	byOtherPath := agentapi.PolicyRule{Match: &agentapi.PolicyMatch{Methods: []string{"DELETE"}, Path: "/v1/branches/release"}, Effect: "block"}
	byOtherMethods := agentapi.PolicyRule{Match: &agentapi.PolicyMatch{Methods: []string{"DELETE", "PUT"}, Path: "/v1/branches/main"}, Effect: "block"}

	if got := block("event-class", "/v1/labels/1", byClass); got != "event-class" {
		t.Fatalf("the first block was handed %q", got)
	}
	if got := block("event-class-again", "/v1/labels/2", byClass); got != "event-class" {
		t.Fatalf("a block by the same rule on another path was handed %q, want the recorded event", got)
	}
	for id, rule := range map[string]any{
		"event-path": byPath, "event-other-path": byOtherPath, "event-other-methods": byOtherMethods, "event-default": "default",
	} {
		if got := block(id, "/v1/branches/main", rule); got != id {
			t.Errorf("a block by another rule was handed %q, want its own event %q", got, id)
		}
	}
	// The same rule, as it comes back from the disk after a restart.
	var spooled any
	encoded, err := json.Marshal(map[string]any{"effect": "block", "match": map[string]any{"methods": []string{"DELETE"}, "path": "/v1/branches/main"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &spooled); err != nil {
		t.Fatal(err)
	}
	if got := block("event-path-again", "/v1/branches/main", spooled); got != "event-path" {
		t.Fatalf("a block by a rule already recorded was handed %q, want the recorded event", got)
	}
	if err := buffer.Stop(); err != nil {
		t.Fatal(err)
	}
	var recorded []string
	for _, event := range shipped() {
		recorded = append(recorded, event.EventID)
		if event.Detail["rule"] == nil {
			t.Errorf("event %s was recorded without its rule: %+v", event.EventID, event.Detail)
		}
	}
	slices.Sort(recorded)
	want := []string{"event-class", "event-default", "event-other-methods", "event-other-path", "event-path"}
	if !slices.Equal(recorded, want) {
		t.Fatalf("recorded events = %s, want %s", strings.Join(recorded, ", "), strings.Join(want, ", "))
	}
}
