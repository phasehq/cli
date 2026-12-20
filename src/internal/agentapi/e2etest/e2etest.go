// Package e2etest holds, for tests, what an Agent needs to use an end-to-end
// encrypted app: an Agent key split the way the Console's clients split it
// for a key-bearing Agent token, an environment key, and a Console that keeps
// the ciphertext it is sent. A failure of the random source panics.
package e2etest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/phasehq/golang-sdk/v2/phase/crypto"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func randomHex(size int) string {
	value := make([]byte, size)
	must(rand.Read(value))
	return hex.EncodeToString(value)
}

// AgentKey is an Agent's key exchange keypair with the token made from it and
// the share the Console keeps for that token.
type AgentKey struct {
	Token           string
	Lookup          string
	PublicKey       string
	PrivateKey      string
	ShareA          string
	WrapKey         string
	WrappedKeyShare string
}

func NewAgentKey() AgentKey {
	pair := must(crypto.RandomKeyPair())
	key := AgentKey{
		Lookup: randomHex(32), PublicKey: hex.EncodeToString(pair.PublicKey[:]), PrivateKey: hex.EncodeToString(pair.SecretKey[:]),
		ShareA: randomHex(32), WrapKey: randomHex(32),
	}
	// share_b = private XOR share_a, wrapped with the token's wrap key.
	shareB := must(crypto.ReconstructSecret(key.PrivateKey, key.ShareA))
	var wrapKey [32]byte
	copy(wrapKey[:], must(hex.DecodeString(key.WrapKey)))
	key.WrappedKeyShare = hex.EncodeToString(must(crypto.EncryptRaw(shareB, wrapKey)))
	key.Token = "pss_agent:v1:" + key.Lookup + ":" + key.PublicKey + ":" + key.ShareA + ":" + key.WrapKey
	return key
}

// Seal encrypts a value to a public key.
func Seal(value, publicKey string) string {
	return must(crypto.EncryptAsymmetric(value, publicKey))
}

// Environment is an environment's seed and salt, with the keypair the seed gives.
type Environment struct {
	Seed, Salt, PublicKey, PrivateKey string
}

func NewEnvironment() Environment {
	environment := Environment{Seed: randomHex(32), Salt: randomHex(32)}
	var err error
	if environment.PublicKey, environment.PrivateKey, err = crypto.GenerateEnvKeyPair(environment.Seed); err != nil {
		panic(err)
	}
	return environment
}

// Open decrypts what was encrypted for the environment.
func (e Environment) Open(ciphertext string) string {
	return must(crypto.DecryptAsymmetric(ciphertext, e.PrivateKey, e.PublicKey))
}

// Digest is what the Console files a key under.
func (e Environment) Digest(key string) string {
	return must(crypto.Blake2bDigest(key, e.Salt))
}

// Secret is a secret of the environment as the Console stores it.
func (e Environment) Secret(id, path, key, value, kind string) Secret {
	return Secret{
		ID: id, Key: Seal(key, e.PublicKey), KeyDigest: e.Digest(key),
		Value: Seal(value, e.PublicKey), Path: path, Tags: []string{}, Type: kind,
	}
}

// Secret is what the Console stores of a secret: ciphertext, a digest of the
// key, and what it files the secret under.
type Secret struct {
	ID, Key, KeyDigest, Value, Comment, Path string
	Tags                                     []string
	Type                                     string
}

// Call is one request the Console was sent.
type Call struct {
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   string
}

// Console is the end-to-end secrets API as an Agent token meets it. It serves
// and keeps ciphertext for the environments it was given, and refuses a call
// for any other the way the Console refuses one no grant covers.
type Console struct {
	// Refuse, when it returns a status, answers a call instead.
	Refuse func(r *http.Request) (int, string)

	mu           sync.Mutex
	environments map[string][]Secret
	calls        []Call
	nextID       int
}

func environmentName(appID, env string) string {
	return appID + "/" + strings.ToLower(env)
}

// Add gives the Console an environment, with the secrets it already holds.
func (c *Console) Add(appID, env string, secrets ...Secret) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.environments == nil {
		c.environments = map[string][]Secret{}
	}
	c.environments[environmentName(appID, env)] = secrets
}

func (c *Console) Has(appID, env string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, held := c.environments[environmentName(appID, env)]
	return held
}

// Secrets is what the Console holds for an environment now.
func (c *Console) Secrets(appID, env string) []Secret {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.environments[environmentName(appID, env)])
}

// TakeCalls returns the calls received since it was last asked.
func (c *Console) TakeCalls() []Call {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.calls
	c.calls = nil
	return calls
}

func refuse(w http.ResponseWriter, status int, code, sentence string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": sentence, "code": code})
}

func ciphertext(value string) bool {
	return strings.HasPrefix(value, "ph:v1:") && strings.Count(value, ":") == 3
}

func (c *Console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, Call{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Header: r.Header.Clone(), Body: string(body)})
	w.Header().Set("Content-Type", "application/json")
	if c.Refuse != nil {
		if status, answer := c.Refuse(r); status != 0 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, answer)
			return
		}
	}
	query := r.URL.Query()
	for _, name := range []string{"dynamic", "include_dynamic", "lease", "lease_ttl"} {
		if query.Has(name) || r.Header.Get(name) != "" {
			refuse(w, http.StatusForbidden, "agent_dynamic_unsupported", "Dynamic secrets are not available to Agents yet.")
			return
		}
	}
	if r.Header.Get("Environment") != "" || query.Has("secret_id") || query.Get("app_id") == "" || query.Get("env") == "" {
		refuse(w, http.StatusBadRequest, "environment_required", "Name the environment with the app_id and env query parameters.")
		return
	}
	name := environmentName(query.Get("app_id"), query.Get("env"))
	secrets, held := c.environments[name]
	if !held {
		w.WriteHeader(http.StatusForbidden)
		access := "read_write"
		if r.Method == http.MethodGet {
			access = "read"
		}
		_, _ = fmt.Fprintf(w, `{"error":"This Workflow has no access to the secrets of %s.","code":"agent_grant_missing","request":{"kind":"setup","title":"Secrets of %s","action":{"type":"agent_connection.app_access","version":1,"appId":%q,"environments":[%q],"access":%q}}}`,
			name, name, query.Get("app_id"), query.Get("env"), access)
		return
	}
	if r.Method == http.MethodGet {
		answer := []map[string]any{}
		for _, secret := range secrets {
			if (r.Header.Get("Path") != "" && secret.Path != r.Header.Get("Path")) ||
				(r.Header.Get("KeyDigest") != "" && secret.KeyDigest != r.Header.Get("KeyDigest")) {
				continue
			}
			answer = append(answer, map[string]any{
				"id": secret.ID, "key": secret.Key, "key_digest": secret.KeyDigest, "value": secret.Value, "comment": secret.Comment,
				"path": secret.Path, "tags": secret.Tags, "type": secret.Type, "lifecycle": "static", "override": nil,
			})
		}
		_ = json.NewEncoder(w).Encode(answer)
		return
	}
	var payload struct {
		Secrets json.RawMessage `json:"secrets"`
	}
	if json.Unmarshal(body, &payload) != nil {
		refuse(w, http.StatusBadRequest, "", "Request body must be valid JSON.")
		return
	}
	if r.Method == http.MethodDelete {
		var ids []string
		_ = json.Unmarshal(payload.Secrets, &ids)
		c.environments[name] = slices.DeleteFunc(secrets, func(secret Secret) bool { return slices.Contains(ids, secret.ID) })
		return
	}
	var writes []map[string]json.RawMessage
	if json.Unmarshal(payload.Secrets, &writes) != nil {
		refuse(w, http.StatusBadRequest, "", "Request body must be valid JSON.")
		return
	}
	for _, write := range writes {
		var entry Secret
		position := -1
		if r.Method == http.MethodPut {
			var id string
			_ = json.Unmarshal(write["id"], &id)
			position = slices.IndexFunc(secrets, func(secret Secret) bool { return secret.ID == id })
			if position < 0 {
				refuse(w, http.StatusNotFound, "", "Secret not found: "+id)
				return
			}
			entry = secrets[position]
		}
		for member, field := range map[string]any{
			"key": &entry.Key, "keyDigest": &entry.KeyDigest, "value": &entry.Value, "comment": &entry.Comment,
			"path": &entry.Path, "tags": &entry.Tags, "type": &entry.Type,
		} {
			if raw, sent := write[member]; sent {
				_ = json.Unmarshal(raw, field)
			}
		}
		if !ciphertext(entry.Key) || !ciphertext(entry.Value) || (entry.Comment != "" && !ciphertext(entry.Comment)) || entry.KeyDigest == "" {
			refuse(w, http.StatusBadRequest, "", "Invalid ciphertext format")
			return
		}
		if slices.ContainsFunc(secrets, func(secret Secret) bool {
			return secret.ID != entry.ID && secret.Path == entry.Path && secret.KeyDigest == entry.KeyDigest
		}) {
			refuse(w, http.StatusConflict, "", "Duplicate secret found")
			return
		}
		if entry.Type == "" {
			entry.Type = "secret"
		}
		if position < 0 {
			c.nextID++
			entry.ID = fmt.Sprintf("secret-%d", c.nextID)
			secrets = append(secrets, entry)
		} else {
			secrets[position] = entry
		}
	}
	c.environments[name] = secrets
}
