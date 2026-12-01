// Package remoteapi defines public endpoint and authenticated manifest wire
// types served by the local Phase AI proxy.
package remoteapi

import (
	"encoding/json"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

type Endpoint struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	TLS           bool   `json:"tls"`
	TLSServerName string `json:"tlsServerName"`
}

type ControlLinks struct {
	ListRequests          string `json:"listRequests"`
	CancelRequest         string `json:"cancelRequest"`
	ConnectionEnvironment string `json:"connectionEnvironment"`
	Connections           string `json:"connections"`
	Connection            string `json:"connection"`
	Capabilities          string `json:"capabilities"`
	Status                string `json:"status"`
	Context               string `json:"context"`
	CreateRequest         string `json:"createRequest"`
	PollRequest           string `json:"pollRequest"`
	Presets               string `json:"presets"`
	Hints                 string `json:"hints"`
}

type StatusConnection struct {
	ConnectionID       string `json:"connectionId"`
	Name               string `json:"name,omitempty"`
	CredentialID       string `json:"credentialId"`
	CredentialName     string `json:"credentialName,omitempty"`
	CredentialProvider string `json:"credentialProvider"`
	CredentialRevision string `json:"credentialRevision,omitempty"`
	ServiceType        string `json:"serviceType"`
	Protocol           string `json:"protocol"`
	State              string `json:"state"`
	// StateReason says why a Connection is not ready, for example
	// access_expired.
	StateReason string     `json:"stateReason,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	// GrantExpiresAt is when time-limited access to the Connection ends.
	GrantExpiresAt *time.Time `json:"grantExpiresAt,omitempty"`
	AppScope
}

// AppScope describes an app Connection (serviceType phase_app): the app, the
// environments it covers and what this Workflow may do in them now. Secrets
// calls go to the Console with the Agent token, never through the proxy.
type AppScope struct {
	App          *agentapi.AppRef          `json:"app,omitempty"`
	Environments []agentapi.AppEnvironment `json:"environments,omitempty"`
	Access       agentapi.AppAccess        `json:"access,omitempty"`
}

type StatusResponse struct {
	SchemaVersion int                `json:"schemaVersion"`
	Kind          string             `json:"kind"`
	SafeToPrint   bool               `json:"safeToPrint"`
	Connections   []StatusConnection `json:"connections"`
	Links         ControlLinks       `json:"links"`
	// LeakProtection is what the proxy does with model traffic: counts and
	// host names only.
	LeakProtection *LeakProtectionStatus `json:"leakProtection,omitempty"`
}

// InventoryKeyRequest is POST /v1/inventory/key: who the registering command
// is, as phaseproxy.NewInventoryIdentity writes it. Empty, it is nobody's.
type InventoryKeyRequest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Tenant        string `json:"tenant,omitempty"`
	Login         string `json:"login,omitempty"`
}

// InventoryKeyResponse answers /v1/inventory/key: what a command indexes
// values with. Format is the scheme of the entries made under Key.
type InventoryKeyResponse struct {
	SchemaVersion int `json:"schemaVersion"`
	// Key is the lookup key: the proxy's tenant's for a command that states
	// the proxy's own login, and one of this proxy process alone for any other.
	Key string `json:"key"`
	// ConfirmKey is the proxy's own login's confirming key for such a command,
	// and a guest's of this process for any other. Scheme 1 uses none.
	ConfirmKey string `json:"confirmKey,omitempty"`
	Format     int    `json:"format"`
	// LiveKey is a key of this proxy process alone, handed to a command of
	// the proxy's own login beside the stored keys above: entries made under
	// it, in LiveFormat, are what the running proxy matches the value by,
	// and are never stored. Absent, the entries under Key are matched.
	LiveKey    string `json:"liveKey,omitempty"`
	LiveFormat int    `json:"liveFormat,omitempty"`
	// KeyID names the keys without giving any: a registration sends it back.
	KeyID string `json:"keyId,omitempty"`
}

// InventoryRequest is POST /v1/inventory: entries built by censor.IndexValue
// with the key the proxy handed the command. Keyed hashes, never a value.
type InventoryRequest struct {
	SchemaVersion int               `json:"schemaVersion"`
	Entries       []json.RawMessage `json:"entries"`
	// LiveEntries are the same values' entries under the live key, entry by
	// entry, from a command that was handed one: Entries then go to the store
	// and these to the running proxy's index.
	LiveEntries []json.RawMessage `json:"liveEntries,omitempty"`
	// Tenant and Login say who the registering command is, as in
	// InventoryKeyRequest, and KeyID which keys its entries were made under.
	Tenant string `json:"tenant,omitempty"`
	Login  string `json:"login,omitempty"`
	KeyID  string `json:"keyId,omitempty"`
	// IDKinds says, entry by entry, what each entry's id is: InventoryIDPhase
	// or InventoryIDKeyName. The client knows which it sent; the proxy never
	// guesses from the id's shape. Absent, every id is taken for a key name.
	IDKinds []string `json:"idKinds,omitempty"`
}

const (
	// InventoryIDPhase is an id the Console issued, such as a secret's id or
	// a lease's id.
	InventoryIDPhase = "phase_id"
	// InventoryIDKeyName is a secret's key name. The Console does not know
	// the key names of an end-to-end encrypted app, so the proxy keeps such
	// an id out of the events it sends.
	InventoryIDKeyName = "key_name"
)

// InventoryResponse counts the values a registration protected and those it
// could not. Partial counts the added values protected only in part.
type InventoryResponse struct {
	SchemaVersion int `json:"schemaVersion"`
	Added         int `json:"added"`
	Unprotected   int `json:"unprotected"`
	Partial       int `json:"partial"`
}

// InterceptionRequest asks the proxy whether Phase's interception is working for the
// command that asks (POST /v1/interception). It says nothing of the command.
type InterceptionRequest struct {
	SchemaVersion int `json:"schemaVersion"`
}

// InterceptionResponse answers /v1/interception.
type InterceptionResponse struct {
	SchemaVersion int `json:"schemaVersion"`
	// Working says the proxy is in the path of the traffic and knows of no model
	// traffic of the command's tool that is passing it unread: a value the
	// command hands out is replaced before it reaches a model.
	Working bool `json:"working"`
	// Reason says why not: not_in_path, tool_unread or leak_protection_off.
	Reason string `json:"reason,omitempty"`
	// Tool is the AI tool the command runs under, when one is known.
	Tool string `json:"tool,omitempty"`
	// Unread lists the tools whose model traffic is passing unread right now,
	// whether or not the command runs under one of them.
	Unread []UnreadTool `json:"unread,omitempty"`
}

// UnreadTool is an AI tool whose model traffic is passing the proxy unread: where
// it is going, and why (tls_refused, model_host_elsewhere, why a connection to
// a host that takes only its own client's TLS was handed over, or why a body or a
// message the tool sent a host that counts such things went on without being read).
type UnreadTool struct {
	Tool   string `json:"tool"`
	Host   string `json:"host"`
	Reason string `json:"reason"`
}

// LeakProtectionStatus describes the proxy's leak protection. It never names a
// value, a secret's id or anything derived from a value.
type LeakProtectionStatus struct {
	Mode           string   `json:"mode"`
	SecretsKnown   int      `json:"secretsKnown"`
	Unprotected    int      `json:"unprotected"`
	Partial        int      `json:"partial"`
	InspectedHosts []string `json:"inspectedHosts"`
	UnreadHosts    []string `json:"unreadHosts"`
	// UnreadReasons says why a host the proxy's table reads is listed under
	// UnreadHosts at this moment: tls_refused while its client's pass-through
	// window is open or a connection opened in one still is, and the reason a
	// connection to it was handed to the service unread, while that
	// connection is open and for a minute after it was opened. It is absent
	// when every such host is being read.
	UnreadReasons map[string][]string `json:"unreadReasons,omitempty"`
	// MirroredHosts counts how the connections went to each host that is sent
	// a copy of its client's TLS hello.
	MirroredHosts []MirroredHostStatus `json:"mirroredHosts,omitempty"`
	// RulesSkipped counts the pattern rules the proxy is not applying: rules
	// of its rule file that this version cannot apply, and rules it depends
	// on that the file does not hold. SkippedRules names them by rule id.
	// Both are absent when every rule applies, as with the shipped file.
	RulesSkipped int      `json:"rulesSkipped,omitempty"`
	SkippedRules []string `json:"skippedRules,omitempty"`
	// Inventory says whether the values the proxy knows outlive it.
	Inventory *LeakInventoryStatus `json:"inventory,omitempty"`
	// UnreadTools lists the AI tools whose model traffic is passing unread at
	// this moment. While a tool is listed, a command it runs is handed no
	// secret values under an Agent login.
	UnreadTools []UnreadTool `json:"unreadTools,omitempty"`
	// Canary says when the Phase canary was last replaced in a request, since
	// this proxy started. It is absent until that has happened.
	Canary *CanaryStatus `json:"canary,omitempty"`
}

// CanaryStatus is the last time the proxy replaced the Phase canary: a fixed
// value that is no secret, which a person sends through an AI tool to see that
// its model traffic is read.
type CanaryStatus struct {
	// Code is the digits the canary's placeholder ended in. The proxy draws
	// them when it starts and tells them nowhere before the canary was
	// replaced, so an answer that holds them came from a request it rewrote.
	Code   string    `json:"code"`
	SeenAt time.Time `json:"seenAt"`
	// Tool is the AI tool the request came from, where the proxy knows it.
	Tool string `json:"tool,omitempty"`
	Host string `json:"host"`
}

// Where the leak protection inventory is kept.
const (
	// LeakInventoryStored: the key is in the system keystore and the entries
	// in a file, so a proxy that starts again knows the same values.
	LeakInventoryStored = "stored"
	// LeakInventoryMemory: the inventory goes with the proxy process.
	LeakInventoryMemory = "memory"
)

// LeakInventoryStatus describes how the leak protection inventory is kept:
// counts and a reason, never an entry, a hash or an id, and nothing of what
// another host or organisation stored.
type LeakInventoryStatus struct {
	// Storage is LeakInventoryStored or LeakInventoryMemory.
	Storage string `json:"storage"`
	// Reason says why the inventory is in memory only: no_keystore,
	// key_unreadable, key_replaced, newer_store_format, store_unreadable,
	// store_busy, store_unusable, no_tenant or not_configured.
	Reason string `json:"reason,omitempty"`
	// Loaded counts the values the proxy knew from the store when it started.
	Loaded int `json:"loaded"`
	// NotLoaded counts stored entries left out at start to leave the index
	// room: each login's registered longest ago. They stay in the store.
	NotLoaded int `json:"notLoaded"`
	// UnmatchedScheme counts stored entries this version cannot match,
	// because they were made by a version that matches differently. They are
	// kept, and matched again once a command reads their value.
	UnmatchedScheme int `json:"unmatchedScheme"`
	// UnmatchedKey reports a store under a key since replaced: none of it was
	// matched, all of it dropped. No count: it does not say whose records.
	UnmatchedKey bool `json:"unmatchedKey"`
	// Unstored counts registrations from commands that are not of the proxy's
	// own login: kept until the proxy exits, counted whatever they held.
	Unstored int `json:"unstored,omitempty"`
	// Dropped counts records of the proxy's own login that a bound of the
	// store dropped when this proxy wrote: they are not stored.
	Dropped int `json:"dropped,omitempty"`
	// Damaged counts stored entries that could not be read.
	Damaged int `json:"damaged,omitempty"`
}

// MirroredHostStatus counts, since the proxy process started, the client
// connections to one host that answers only its own client's TLS.
type MirroredHostStatus struct {
	Host string `json:"host"`
	// Copied is how many were opened with a copy of the client's hello and
	// read.
	Copied int `json:"copied"`
	// Rebuilt is how many times the hello sent was rebuilt from one that
	// offered a session, because that client had not been seen without one.
	// Such a hello can differ from the client's own in its padding. It is
	// counted whether or not the service took it.
	Rebuilt int `json:"rebuilt"`
	// PassedThrough is how many were handed to the service unread, by reason.
	PassedThrough map[string]int `json:"passedThrough,omitempty"`
}

// ConnectionDetail is what an Agent may read about one of its Connections. It
// never carries a secret, a decoy, or a host the definition does not name.
type ConnectionDetail struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	ServiceType string `json:"serviceType"`
	// State is ready, expired or unavailable; StateReason says why a sealed
	// value could not be opened.
	State       string `json:"state"`
	StateReason string `json:"stateReason,omitempty"`
	// Definition, ValueRevision and KeyVersion describe a custom HTTP
	// Connection and are absent for packaged services.
	Definition    map[string]any `json:"definition,omitempty"`
	ValueRevision *int           `json:"valueRevision,omitempty"`
	KeyVersion    *int           `json:"keyVersion,omitempty"`
	// Policy is the Connection's access policy, with this Workflow's temporary
	// allows, as the Console sent it: rules, temporary allows and the managed
	// secret guard.
	Policy *agentapi.AccessPolicy `json:"policy,omitempty"`
	// GrantExpiresAt is when time-limited access ends; ExpiredAt is when it
	// ended. Request is a complete body for POST /v1/requests that asks to
	// renew expired access.
	GrantExpiresAt *time.Time      `json:"grantExpiresAt,omitempty"`
	ExpiredAt      *time.Time      `json:"expiredAt,omitempty"`
	Request        json.RawMessage `json:"request,omitempty"`
	AppScope
}

// PresetsResponse lists the provider presets a Connection can be asked for by
// ID.
type PresetsResponse struct {
	SchemaVersion int               `json:"schemaVersion"`
	Kind          string            `json:"kind"`
	Presets       []agentapi.Preset `json:"presets"`
}

// Hint is one recent dead end and, where there is one, the request that asks
// a member to open it.
type Hint struct {
	Kind           string          `json:"kind"`
	Reason         string          `json:"reason"`
	Host           string          `json:"host,omitempty"`
	StatusCode     int             `json:"statusCode,omitempty"`
	Method         string          `json:"method,omitempty"`
	Path           string          `json:"path,omitempty"`
	Class          string          `json:"class,omitempty"`
	ConnectionID   string          `json:"connectionId,omitempty"`
	ConnectionName string          `json:"connectionName,omitempty"`
	Preset         string          `json:"preset,omitempty"`
	Service        string          `json:"service,omitempty"`
	Request        json.RawMessage `json:"request,omitempty"`
	Count          int             `json:"count"`
	FirstAt        time.Time       `json:"firstAt"`
	LatestAt       time.Time       `json:"latestAt"`
}

type HintsResponse struct {
	SchemaVersion int    `json:"schemaVersion"`
	Kind          string `json:"kind"`
	Hints         []Hint `json:"hints"`
}

type ConnectionsResponse struct {
	SchemaVersion int                `json:"schemaVersion"`
	Kind          string             `json:"kind"`
	Connections   []ConnectionDetail `json:"connections"`
}

type ConnectionResponse struct {
	SchemaVersion int    `json:"schemaVersion"`
	Kind          string `json:"kind"`
	ConnectionDetail
}

// StopResponse acknowledges POST /v1/stop: the proxy is stopping.
type StopResponse struct {
	SchemaVersion int  `json:"schemaVersion"`
	Stopping      bool `json:"stopping"`
}

type ManifestResponse struct {
	SchemaVersion      int                               `json:"schemaVersion"`
	ConfigGeneration   int                               `json:"configGeneration"`
	Proxy              Endpoint                          `json:"proxy"`
	Postgres           *Endpoint                         `json:"postgres,omitempty"`
	CACertificatePEM   string                            `json:"caCertificatePem"`
	Links              ControlLinks                      `json:"links"`
	ProcessEnvironment phaseproxy.ProcessEnvironmentPlan `json:"processEnvironment"`
	Discover           agentapi.DiscoverResponse         `json:"discover"`
}
