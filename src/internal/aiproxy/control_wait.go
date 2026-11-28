package aiproxy

import (
	"strings"
	"sync"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
)

// controlWaitWindow is how long, in all, the proxy waits on one request: it
// asks the Console every controlPollInterval for that long, however the time
// is split over calls, and then stops. A member who is about to approve does
// so within it. After it a call that asks to wait is answered at once, so the
// Console is asked again only when the Agent, or the human through it, asks.
// Each ask counts against the plan's rate limit, and a request can stay
// pending for days. Tests shorten it.
var controlWaitWindow = time.Minute

// maxRequestWaits bounds the requests whose waiting is on record. A Workflow
// has at most 20 pending requests.
const maxRequestWaits = 256

// requestWaits records, per request, how much of the wait window is used and
// what the Console last said while it was pending. The zero value is ready.
type requestWaits struct {
	mu      sync.Mutex
	entries map[string]*requestWait
}

type requestWait struct {
	// waited is the time granted to calls that wait, less what they gave back.
	waited time.Duration
	// checked is when the Console was last asked, and pending what it said
	// then, while the request was pending.
	checked time.Time
	pending *agentapi.RequestResponse
}

func (w *requestWaits) entry(id string, now time.Time) *requestWait {
	if w.entries == nil {
		w.entries = map[string]*requestWait{}
	}
	if entry, ok := w.entries[id]; ok {
		return entry
	}
	if len(w.entries) >= maxRequestWaits {
		// Make room: the request the Console was asked about longest ago.
		oldest, at := "", now
		for other, entry := range w.entries {
			if oldest == "" || entry.checked.Before(at) {
				oldest, at = other, entry.checked
			}
		}
		delete(w.entries, oldest)
	}
	entry := &requestWait{}
	w.entries[id] = entry
	return entry
}

// grant gives a call what is left of the request's wait window, at most what
// it asked for, and takes it off the window at once: two calls that wait on
// one request share the window and never each get the whole of it.
func (w *requestWaits) grant(id string, asked time.Duration, now time.Time) time.Duration {
	if asked <= 0 {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	entry := w.entry(id, now)
	left := controlWaitWindow - entry.waited
	if left <= 0 {
		return 0
	}
	if asked > left {
		asked = left
	}
	entry.waited += asked
	return asked
}

// giveBack returns the part of a grant a call did not wait out.
func (w *requestWaits) giveBack(id string, unused time.Duration) {
	if unused <= 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if entry, ok := w.entries[id]; ok {
		if entry.waited -= unused; entry.waited < 0 {
			entry.waited = 0
		}
	}
}

// ended reports a request whose wait window is used up.
func (w *requestWaits) ended(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	entry, ok := w.entries[id]
	return ok && entry.waited >= controlWaitWindow
}

// recent is what the Console said of a pending request, when it was asked
// less than one poll interval ago: a call that does not wait is answered from
// it, so an Agent that asks in a loop reaches the Console no more often than
// a wait does. Nil when the Console has to be asked.
func (w *requestWaits) recent(id string, now time.Time) *agentapi.RequestResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	entry, ok := w.entries[id]
	if !ok || entry.pending == nil || now.Sub(entry.checked) >= pollInterval() {
		return nil
	}
	answer := *entry.pending
	return &answer
}

// note records what the Console said of a request. A request that is no
// longer pending is forgotten: its answer is final, and the Console's to give.
func (w *requestWaits) note(response *agentapi.RequestResponse, now time.Time) {
	if response == nil || response.ID == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !strings.EqualFold(response.Status, "pending") {
		delete(w.entries, response.ID)
		return
	}
	entry := w.entry(response.ID, now)
	kept := *response
	entry.checked, entry.pending = now, &kept
}

// pollInterval is the pace the Console is asked at while a call waits.
func pollInterval() time.Duration {
	if controlPollInterval > 0 {
		return controlPollInterval
	}
	return defaultControlPollInterval
}
