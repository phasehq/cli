package aiproxy

import (
	"context"
	"errors"
	"time"

	"github.com/phasehq/cli/internal/airuntime"
)

// monitor refreshes the proxy's config until the proxy stops. Time alone
// never ends it: there is no expiry to wait for. It returns when the context
// ends, or once a refresh was final for the proxy (see settleRefresh).
func (e *Engine) monitor(ctx context.Context, state *runtimeState) {
	interval := e.RefreshInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if refreshFromMonitor(ctx, state, true) {
				return
			}
		case <-state.refreshRequests:
			if refreshFromMonitor(ctx, state, false) {
				return
			}
		}
	}
}

// refreshFromMonitor applies one config refresh and reports whether the
// monitor must stop. Only the periodic refresh decides the proxy's health on
// a transient failure: an extra refresh that cannot reach the Console leaves
// the proxy as the last periodic refresh found it.
func refreshFromMonitor(ctx context.Context, state *runtimeState, periodic bool) bool {
	_, err := state.refreshConfig(ctx)
	if err == nil {
		return false
	}
	if state.settleRefresh(err) {
		return true
	}
	if periodic && !state.throttledWhileFresh(err) {
		state.setUnhealthy()
	}
	return false
}

// settleRefresh ends the proxy when a failed config fetch is final, and
// reports whether it was. Two failures are: the Console says this caller's
// access is revoked (HTTP 401, or the code agent_access_revoked), and the
// Console's config was one the proxy cannot serve. Anything else is
// transient, and what it means for the proxy's health is the caller's to say.
func (s *runtimeState) settleRefresh(err error) bool {
	switch {
	case airuntime.AccessRevoked(err):
		s.setUnhealthy()
		s.fail(airuntime.ErrAccessRevoked)
		return true
	case errors.Is(err, errRefreshedConfigRejected):
		s.setUnhealthy()
		s.fail(err)
		return true
	}
	return false
}
