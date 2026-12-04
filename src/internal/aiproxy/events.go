package aiproxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

const (
	maxBufferedEvents = 1000
	eventBatchSize    = 50
	// Console's limits for the request-derived fields. A denial that Console
	// refuses would block every later batch, so the fields are clamped here.
	maxEventMethodLength = 32
	maxEventHostLength   = 512
	maxEventPathLength   = 4096
	// A call of a kind already recorded is counted and not recorded for
	// eventRepeatWindow: an Agent that makes one kind of call thousands of
	// times would otherwise fill the Console with rows that say the same thing.
	eventRepeatWindow = 10 * time.Minute
	// maxEventKinds bounds the kinds remembered. Past it the kinds whose window
	// has ended are forgotten, then the one recorded longest ago.
	maxEventKinds = 2048
)

// eventIdentifier mirrors Console's identifier rule for method and reason.
var eventIdentifier = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)

var credentialShape = regexp.MustCompile(`(?i)(?:pss_(?:user|service|agent):v\d+:[^\s]+|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-(?:proj-|admin-)?[A-Za-z0-9_-]{16,})`)

type eventBuffer struct {
	state *runtimeState
	// leak, when set, is the leak protection inventory: a value registered
	// there is kept out of the request-derived fields like a secret of the
	// proxy's own.
	leak     *leakGuard
	interval time.Duration
	input    chan agentapi.Event
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
	spool    *eventSpool
	replay   []agentapi.Event
	stopErr  error
	// repeats remembers the kinds of call recorded lately; clock is its time
	// source, and nil means time.Now.
	repeats eventRepeats
	clock   func() time.Time
}

// eventKind is what makes two events the same kind of call: who called what,
// what the proxy did with it, and whether the service took it. The path, the
// exact status, the timings and the sizes differ from one call of a kind to
// the next and are no part of it.
type eventKind struct {
	eventType, grantID, host, method, decision, outcome, reason string
	// statusClass is the hundreds of the status code: a call the service
	// starts refusing or failing is a kind of its own, and is recorded.
	statusClass int
	// The detail members that tell one kind of call from another. rule is the
	// rule that stopped the call: a block by one rule does not stand for a
	// block by another, on another path.
	class, operation, connectionID, rule string
}

// kindOfEvent reads an event's kind once its fields are safe to keep. Leak
// protection events have none: they keep a pace of their own (emitLeakEvent),
// and each one names what the others did not.
func kindOfEvent(event agentapi.Event) (eventKind, bool) {
	if event.EventType == leakEventType {
		return eventKind{}, false
	}
	text := func(name string) string {
		value, _ := event.Detail[name].(string)
		return value
	}
	return eventKind{
		eventType: event.EventType, grantID: event.GrantID, host: event.Host, method: event.Method,
		decision: event.ProxyDecision, outcome: event.Outcome, reason: event.Reason,
		statusClass: event.StatusCode / 100,
		class:       text("class"), operation: text("operation"), connectionID: text("connectionId"),
		rule: ruleOfEvent(event),
	}, true
}

// ruleOfEvent is the rule an event's detail names, as text that is the same
// for the same rule. A rule is at most a class or a few methods and a path
// glob, each bounded before the event is kept.
func ruleOfEvent(event agentapi.Event) string {
	rule, present := event.Detail["rule"]
	if !present {
		return ""
	}
	encoded, err := json.Marshal(rule)
	if err != nil {
		return ""
	}
	return string(encoded)
}

// eventRepeat is what is remembered of one kind of call.
type eventRepeat struct {
	// recorded is when an event of the kind was last recorded and eventID is
	// that event's. eventID is empty when that event was lost on its way out.
	recorded time.Time
	eventID  string
	// skipped counts the events of the kind that came after it.
	skipped int
}

// eventRepeats records a kind of call once, then at most once in
// eventRepeatWindow, and counts the calls in between.
type eventRepeats struct {
	mu    sync.Mutex
	kinds map[eventKind]*eventRepeat
}

// note says whether an event of a kind is recorded now. When it is, repeats is
// how many of its kind were counted and not recorded since the last that was.
// When it is not, recordedID is the ID of that last one: the row that stands
// for this call.
func (r *eventRepeats) note(kind eventKind, eventID string, now time.Time) (record bool, repeats int, recordedID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.kinds[kind]
	if entry != nil && entry.eventID != "" && now.Sub(entry.recorded) < eventRepeatWindow {
		entry.skipped++
		return false, 0, entry.eventID
	}
	if entry == nil {
		if r.kinds == nil {
			r.kinds = make(map[eventKind]*eventRepeat)
		}
		if len(r.kinds) >= maxEventKinds {
			r.forget(now)
		}
		entry = &eventRepeat{}
		r.kinds[kind] = entry
	}
	repeats = entry.skipped
	entry.recorded, entry.eventID, entry.skipped = now, eventID, 0
	return true, repeats, ""
}

// forget makes room for a new kind: the kinds whose window has ended go, and
// when none has, the one recorded longest ago. What was counted for a
// forgotten kind is lost.
func (r *eventRepeats) forget(now time.Time) {
	var oldest eventKind
	var oldestAt time.Time
	found, expired := false, false
	for kind, entry := range r.kinds {
		if now.Sub(entry.recorded) >= eventRepeatWindow {
			delete(r.kinds, kind)
			expired = true
			continue
		}
		if !found || entry.recorded.Before(oldestAt) {
			oldest, oldestAt, found = kind, entry.recorded, true
		}
	}
	if !expired && found {
		delete(r.kinds, oldest)
	}
}

// lost takes back the record of an event that never left the proxy, so the
// next call of its kind is recorded and counts this one among its repeats.
func (r *eventRepeats) lost(kind eventKind, eventID string, repeats int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry := r.kinds[kind]; entry != nil && entry.eventID == eventID {
		entry.eventID = ""
		entry.skipped += repeats + 1
	}
}

func (b *eventBuffer) now() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func newEventBuffer(state *runtimeState, interval time.Duration, spoolDirectory string, spoolMaxBytes int64) (*eventBuffer, error) {
	if interval <= 0 {
		interval = time.Second
	}
	spool, err := openEventSpool(spoolDirectory, state.envelope.Run, spoolMaxBytes)
	if err != nil {
		return nil, err
	}
	buffer := &eventBuffer{
		state: state, interval: interval, input: make(chan agentapi.Event, 256),
		stop: make(chan struct{}), done: make(chan struct{}), spool: spool,
	}
	replay, err := spool.Load()
	if err != nil {
		return nil, err
	}
	for index := range replay {
		if !buffer.safe(&replay[index]) || !durableAuditEvent(replay[index]) {
			return nil, errors.New("Agent denial/error audit spool contains an unsafe event")
		}
	}
	buffer.replay = replay
	go buffer.loop()
	return buffer, nil
}

// Emit records an event and returns the ID to hand to the caller of the
// request it is about: the event's own, or, when the event is one of a kind
// recorded in the last eventRepeatWindow and so is only counted, the ID of the
// recorded event that stands for it.
func (b *eventBuffer) Emit(event agentapi.Event) string {
	// A failure that recorded no event has nothing to report, and the Console
	// would refuse an event without an ID, and every batch after it.
	if b == nil || event.EventID == "" {
		return event.EventID
	}
	redactRequestFields(&event, b.state.eventSecrets(), b.leak.holdsRegistered)
	durable := durableAuditEvent(event)
	if !b.safe(&event) {
		if durable {
			b.state.fail(errors.New("Agent denial/error audit event failed redaction validation"))
		}
		return event.EventID
	}
	if path, ok := event.Detail["path"].(string); ok && b.leak.holdsRegistered(path) {
		delete(event.Detail, "path")
	}
	// The kind is read from the fields as they will be kept, so it is bounded
	// like them whatever the Agent sent.
	kind, paced := kindOfEvent(event)
	repeats := 0
	if paced {
		record, counted, recordedID := b.repeats.note(kind, event.EventID, b.now())
		if !record {
			return recordedID
		}
		if repeats = counted; repeats > 0 {
			event.Detail["repeats"] = repeats
		}
	}
	if durable {
		if err := b.spool.Persist(event); err != nil {
			b.state.fail(err)
			return event.EventID
		}
	}
	select {
	case b.input <- event:
	default:
		// Ordinary allow events may shed under sustained pressure. Denials and
		// errors were fsync'd above and are discovered from the spool on the next
		// flush tick, so they cannot silently disappear here. A shed event is
		// not left standing for its kind: the next call of the kind is recorded.
		if paced && !durable {
			b.repeats.lost(kind, event.EventID, repeats)
		}
	}
	return event.EventID
}

// safe is the last check before an event is kept. The request-derived fields
// carry text the Agent supplied, so they are compared with every secret the
// proxy holds. The other fields are written by the proxy from its own
// constants and the Console's identifiers; they are compared with what the
// Console and the proxy issued (the proxy's password, decoys) and not with
// live Connection values. A member chooses a custom Connection's value, and
// one that happened to be a substring of "request" or of a random event ID
// would otherwise fail every such event, and the proxy with it.
func (b *eventBuffer) safe(event *agentapi.Event) bool {
	if event.Port < 0 || event.Port > 65535 {
		return false
	}
	issued, secrets := b.state.issuedSecrets(), b.state.eventSecrets()
	for _, field := range []string{event.EventID, event.GrantID, event.EventType, event.Protocol, event.Provider,
		event.ProxyDecision, event.Outcome, event.CredentialAction, event.Reason} {
		if credentialShape.MatchString(field) || containsAny(field, issued) {
			return false
		}
	}
	for _, field := range []string{event.Method, event.Host, event.Path} {
		if credentialShape.MatchString(field) || containsAny(field, secrets) {
			return false
		}
	}
	event.Detail = safeEventDetail(event.Detail, secrets)
	return true
}

// Request-derived fields are the only part of an event the Agent controls, and
// it can put anything in them before its request is refused. A denial still
// has to be recorded, so an unsafe value is replaced instead of treated as a
// redaction failure; every other field is written by the proxy, and an unsafe
// value there still fails closed in safe().
func redactRequestFields(event *agentapi.Event, secrets []string, registered func(string) bool) {
	if event.Method == "" || len(event.Method) > maxEventMethodLength ||
		!eventIdentifier.MatchString(event.Method) || !safeEventText(event.Method, secrets) || registered(event.Method) {
		event.Method = "UNKNOWN"
	}
	if event.Host == "" || len(event.Host) > maxEventHostLength ||
		containsControlCharacter(event.Host) || !safeEventText(event.Host, secrets) || registered(event.Host) {
		event.Host = "redacted.invalid"
	}
	if len(event.Path) > maxEventPathLength || containsControlCharacter(event.Path) ||
		!safeEventText(event.Path, secrets) || registered(event.Path) {
		event.Path = "/redacted"
	}
}

func containsControlCharacter(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] == 0x7f {
			return true
		}
	}
	return false
}

// outcomeScrubbed marks a response the proxy passed on only after replacing
// credential material in it. It is kept like a denial: it must reach the
// Console.
const outcomeScrubbed = "scrubbed"

func durableAuditEvent(event agentapi.Event) bool {
	return event.Outcome == "denied" || event.Outcome == "error" || event.ProxyDecision == "block" ||
		event.Outcome == outcomeScrubbed
}

// eventDetailText, eventDetailNumbers and eventDetailFlags are the only detail
// members an event may carry besides aws_sigv4_failure, path and rule: what
// the access policy or the secret guard decided, what leak protection
// found (counts, whether the counts were capped, rule labels, placeholders,
// how the connection was captured and by which peer, how severe the finding
// is and how much an unread reason covers), or how many calls of the event's
// kind were counted and not recorded before it (repeats), flat and bounded.
// An event never carries a request or response value, nor the request an ask
// offers.
var (
	eventDetailText = []string{
		"connectionId", "connectionName", "class", "method", "operation", "harness", "mode", "where", "labels", "placeholders",
		"capture", "peer", "severity", "scope",
	}
	eventDetailNumbers = []string{
		"scrubbedValues", "inventoryHits", "ruleRedactions", "ruleAlerts", "signedFindings", "placeholderCount", "replacedCount", "windowSeconds",
		"repeats",
	}
	// A flag is kept only when it is set: absent, it is false.
	eventDetailFlags = []string{"placeholdersCapped"}
)

// Console's limits for detail values.
const (
	maxEventDetailTextLength = 512
	maxEventRulePathLength   = 1024
)

func safeEventDetail(detail map[string]any, secrets []string) map[string]any {
	result := map[string]any{}
	if value, ok := detail["aws_sigv4_failure"].(string); ok && len(value) <= 64 &&
		controlIdentifier.MatchString(value) && safeEventText(value, secrets) {
		result["aws_sigv4_failure"] = value
	}
	for _, name := range eventDetailText {
		if value, ok := detail[name].(string); ok && value != "" && len(value) <= maxEventDetailTextLength &&
			!containsControlCharacter(value) && safeEventText(value, secrets) {
			result[name] = value
		}
	}
	if value, ok := detail["path"].(string); ok && value != "" && len(value) <= maxEventPathLength &&
		!containsControlCharacter(value) && safeEventText(value, secrets) {
		result["path"] = value
	}
	if rule, ok := safeEventRule(detail["rule"], secrets); ok {
		result["rule"] = rule
	}
	for _, name := range eventDetailNumbers {
		switch value := detail[name].(type) {
		case int:
			result[name] = value
		case float64:
			// A spooled event comes back from JSON with every number a float.
			if value >= 0 && value <= 1<<31 && value == float64(int(value)) {
				result[name] = int(value)
			}
		}
	}
	for _, name := range eventDetailFlags {
		if set, ok := detail[name].(bool); ok && set {
			result[name] = true
		}
	}
	return result
}

// safeEventRule accepts the rule a policy answer names: "default",
// "secret_guard", or one rule object with an effect and exactly one of a
// class or a match.
// It returns the rule rebuilt from its known members only, so nothing else
// rides along. A spooled event comes back from JSON with generic values, so
// both forms are read.
func safeEventRule(value any, secrets []string) (any, bool) {
	text := func(raw any, limit int) (string, bool) {
		value, ok := raw.(string)
		return value, ok && value != "" && len(value) <= limit && !containsControlCharacter(value) && safeEventText(value, secrets)
	}
	switch rule := value.(type) {
	case string:
		return rule, rule == "default" || rule == phaseproxy.SecretGuardRule
	case agentapi.PolicyRule:
		encoded := map[string]any{"effect": rule.Effect}
		if rule.Match != nil {
			match := map[string]any{}
			if len(rule.Match.Methods) > 0 {
				methods := make([]any, 0, len(rule.Match.Methods))
				for _, method := range rule.Match.Methods {
					methods = append(methods, method)
				}
				match["methods"] = methods
			}
			if rule.Match.Path != "" {
				match["path"] = rule.Match.Path
			}
			encoded["match"] = match
		} else {
			encoded["class"] = rule.Class
		}
		return safeEventRule(encoded, secrets)
	case map[string]any:
		effect, ok := text(rule["effect"], 16)
		if !ok {
			return nil, false
		}
		result := map[string]any{"effect": effect}
		rawMatch, hasMatch := rule["match"].(map[string]any)
		class, hasClass := text(rule["class"], 32)
		if hasMatch == hasClass {
			return nil, false
		}
		if hasClass {
			// A spooled rule may come from an older build; only the four classes go out.
			switch class {
			case agentapi.ClassRead, agentapi.ClassCreate, agentapi.ClassUpdate, agentapi.ClassDelete:
			default:
				return nil, false
			}
			result["class"] = class
			return result, true
		}
		match := map[string]any{}
		if rawMethods, present := rawMatch["methods"]; present {
			list, ok := rawMethods.([]any)
			if !ok || len(list) == 0 || len(list) > 9 {
				return nil, false
			}
			methods := make([]string, 0, len(list))
			for _, raw := range list {
				method, ok := text(raw, maxEventMethodLength)
				if !ok {
					return nil, false
				}
				methods = append(methods, method)
			}
			match["methods"] = methods
		}
		if rawPath, present := rawMatch["path"]; present {
			path, ok := text(rawPath, maxEventRulePathLength)
			if !ok {
				return nil, false
			}
			match["path"] = path
		}
		if len(match) == 0 {
			return nil, false
		}
		result["match"] = match
		return result, true
	default:
		return nil, false
	}
}

func safeEventText(value string, secrets []string) bool {
	if credentialShape.MatchString(value) || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(value, secret) {
			return false
		}
	}
	return true
}

func (b *eventBuffer) loop() {
	defer close(b.done)
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()
	pending := append(make([]agentapi.Event, 0, eventBatchSize+len(b.replay)), b.replay...)
	b.replay = nil
	for {
		select {
		case event := <-b.input:
			if len(pending) < maxBufferedEvents {
				pending = append(pending, event)
			}
			if len(pending) >= eventBatchSize {
				pending = b.flush(pending)
			}
		case <-ticker.C:
			pending = b.mergeSpooled(pending)
			pending = b.flush(pending)
		case <-b.stop:
			for {
				select {
				case event := <-b.input:
					if len(pending) < maxBufferedEvents {
						pending = append(pending, event)
					}
				default:
					pending = b.mergeSpooled(pending)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					if !b.flushAllWithContext(ctx, pending) {
						b.stopErr = errors.New("the Agent's last events could not be sent to Phase before the proxy stopped")
					}
					cancel()
					return
				}
			}
		}
	}
}

func (b *eventBuffer) mergeSpooled(pending []agentapi.Event) []agentapi.Event {
	spooled, err := b.spool.Load()
	if err != nil {
		b.state.fail(err)
		return pending
	}
	known := make(map[string]struct{}, len(pending))
	for _, event := range pending {
		known[event.EventID] = struct{}{}
	}
	for index := range spooled {
		if _, exists := known[spooled[index].EventID]; exists {
			continue
		}
		if !b.safe(&spooled[index]) || !durableAuditEvent(spooled[index]) {
			b.state.fail(errors.New("Agent denial/error audit spool contains an unsafe event"))
			continue
		}
		pending = append(pending, spooled[index])
		known[spooled[index].EventID] = struct{}{}
	}
	return pending
}

func (b *eventBuffer) flush(pending []agentapi.Event) []agentapi.Event {
	if len(pending) == 0 {
		return pending
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for len(pending) > 0 {
		count := eventBatchSize
		if len(pending) < count {
			count = len(pending)
		}
		if !b.flushWithContext(ctx, pending[:count]) {
			return pending
		}
		pending = pending[count:]
	}
	return nil
}

// flushWithContext sends one batch and reports whether none of it is left to
// send. The Console refuses a whole batch for one event it will never take (a
// malformed one, or one under a grant it cannot find), and names it. Such an
// event is given up, so that it does not hold back every event after it for
// as long as the proxy runs, and the rest of the batch is sent again.
func (b *eventBuffer) flushWithContext(ctx context.Context, pending []agentapi.Event) bool {
	// Every resend follows a refusal that named an event, so there is at most
	// one for each event of the batch.
	for resends := len(pending); len(pending) > 0 && resends >= 0; resends-- {
		_, err := b.state.client.ShipEvents(ctx, b.state.envelope, agentapi.EventBatch{
			BatchID: randomEventID("batch-"),
			Events:  pending,
		})
		delivered := pending
		if err != nil {
			kept, refused := splitRefusedEvents(pending, err)
			if len(refused) == 0 {
				return false
			}
			for _, event := range refused {
				// The next call of its kind is recorded: no row stands for it.
				if kind, paced := kindOfEvent(event); paced {
					b.repeats.lost(kind, event.EventID, 0)
				}
			}
			delivered, pending = refused, kept
		} else {
			pending = nil
		}
		if err := b.spool.Acknowledge(delivered); err != nil {
			b.state.fail(fmt.Errorf("acknowledge durable Agent audit events: %w", err))
			return false
		}
	}
	return len(pending) == 0
}

// splitRefusedEvents takes out of a batch the events the Console named when
// it refused the batch for good. It names none when the refusal is one a
// later attempt may not get: a failure to reach the Console, an error it
// calls retryable, or an answer about the caller and not about the events.
func splitRefusedEvents(batch []agentapi.Event, err error) (kept, refused []agentapi.Event) {
	var apiError *agentapi.Error
	if !errors.As(err, &apiError) || apiError.Retryable || len(apiError.EventIndexes) == 0 {
		return batch, nil
	}
	switch status := apiError.StatusCode; {
	case status < 400 || status >= 500,
		status == http.StatusUnauthorized, status == http.StatusForbidden,
		status == http.StatusRequestTimeout, status == http.StatusTooManyRequests:
		return batch, nil
	}
	named := make(map[int]bool, len(apiError.EventIndexes))
	for _, index := range apiError.EventIndexes {
		if index >= len(batch) {
			return batch, nil
		}
		named[index] = true
	}
	for index, event := range batch {
		if named[index] {
			refused = append(refused, event)
		} else {
			kept = append(kept, event)
		}
	}
	return kept, refused
}

func (b *eventBuffer) flushAllWithContext(ctx context.Context, pending []agentapi.Event) bool {
	for len(pending) > 0 {
		count := eventBatchSize
		if len(pending) < count {
			count = len(pending)
		}
		if !b.flushWithContext(ctx, pending[:count]) {
			return false
		}
		pending = pending[count:]
	}
	return true
}

func (b *eventBuffer) Stop() error {
	b.once.Do(func() { close(b.stop) })
	<-b.done
	return b.stopErr
}

func randomEventID(prefix string) string {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return prefix + "00000000000000000000000000000000"
	}
	return prefix + hex.EncodeToString(value)
}

func newRequestEvent(binding *binding, method, host string, port int, requestPath string, decision, outcome, reason string, status int, latency time.Duration, action string) agentapi.Event {
	grantID, provider := "", "proxy"
	if binding != nil {
		grantID = binding.connection.GrantID
		provider = binding.connection.ServiceType
	}
	return agentapi.Event{
		EventID: randomEventID("event-"), CreatedAt: time.Now().UTC(), GrantID: grantID,
		EventType: "request", Protocol: "http", Method: method, Host: host, Port: port, Path: requestPath,
		Provider: provider, StatusCode: status, ProxyDecision: decision, Outcome: outcome,
		LatencyMS: latency.Milliseconds(), CredentialAction: action, Reason: reason, Detail: map[string]any{},
	}
}
