package devicekey

import (
	"net/http"
	"sync"
	"time"

	"github.com/phasehq/golang-sdk/v2/phase/dpop"
)

// missingKeyRecheck is how long a process that found no usable device key
// waits before it looks again. A short-lived command looks once; a proxy
// that runs for days picks up a key made by a later login.
const missingKeyRecheck = 30 * time.Second

// signing is this process's request signing. It is off until EnableSigning
// is called, so a test or a caller that never asks for it never reads a
// keystore or a key file.
var signing struct {
	sync.Mutex
	enabled bool
	store   Store
	key     *Key
	recheck time.Time
}

// EnableSigning turns on request signing for this process with the device
// key in store. The key is loaded when the first request with a Phase token
// is sent, not before.
func EnableSigning(store Store) {
	signing.Lock()
	defer signing.Unlock()
	signing.enabled, signing.store, signing.key, signing.recheck = true, store, nil, time.Time{}
}

// DisableSigning turns request signing off again and forgets the key.
func DisableSigning() {
	signing.Lock()
	defer signing.Unlock()
	signing.enabled, signing.store, signing.key, signing.recheck = false, Store{}, nil, time.Time{}
}

// UseForSigning makes key the one this process signs with from now on: a
// login that has just made or loaded the device key signs its own first
// requests with it.
func UseForSigning(key *Key) {
	signing.Lock()
	defer signing.Unlock()
	signing.key, signing.recheck = key, time.Time{}
}

// signingKey returns the key to sign with, or nil when signing is off or
// this machine has no usable device key.
func signingKey() *Key {
	signing.Lock()
	defer signing.Unlock()
	if !signing.enabled {
		return nil
	}
	if signing.key != nil {
		return signing.key
	}
	now := time.Now()
	if now.Before(signing.recheck) {
		return nil
	}
	key, err := signing.store.Load()
	if err != nil {
		signing.recheck = now.Add(missingKeyRecheck)
		return nil
	}
	signing.key = key
	return key
}

// SignRequest adds the device proof (the DPoP header) to a request that
// carries a Phase bearer token. With signing off, no device key, or a key
// that cannot sign, the request is left without the header: it goes out
// unsigned, and only a token pinned to a device is refused for that.
func SignRequest(req *http.Request) error {
	if req == nil || req.Header.Get("Authorization") == "" {
		return nil
	}
	key := signingKey()
	if key == nil {
		return nil
	}
	return dpop.SignRequest(key, req)
}

// Transport wraps the transport of an HTTP client that sends Phase tokens,
// so every request through it carries the device proof.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if wrapped, ok := base.(*signingTransport); ok {
		return wrapped
	}
	return &signingTransport{base: base}
}

type signingTransport struct{ base http.RoundTripper }

func (t *signingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" || signingKey() == nil {
		return t.base.RoundTrip(req)
	}
	// A transport must not change the request it is given.
	signed := req.Clone(req.Context())
	signQuietly(signed)
	return t.base.RoundTrip(signed)
}

// signQuietly signs when it can: nothing about the device key may stop a
// request from being sent.
func signQuietly(req *http.Request) {
	defer func() { _ = recover() }()
	_ = SignRequest(req)
}

// CloseIdleConnections passes through, so http.Client.CloseIdleConnections
// still reaches the transport underneath.
func (t *signingTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Unwrap returns the transport that Transport wrapped, or the one given
// when it is not a signing transport.
func Unwrap(transport http.RoundTripper) http.RoundTripper {
	if wrapped, ok := transport.(*signingTransport); ok {
		return wrapped.base
	}
	return transport
}
