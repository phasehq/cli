package phase

import (
	"fmt"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/agentapi/e2etest"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
)

// referenceConsole holds an end-to-end encrypted app with two environments the
// Workflow may read, one it may only write and one it was not granted, a
// second end-to-end encrypted app and a server-side encrypted one. Its secrets
// refer to each other.
func referenceConsole(t *testing.T) *encryptedConsole {
	t.Helper()
	console := newEncryptedConsole(t)
	development, staging, billing, preview := e2etest.NewEnvironment(), e2etest.NewEnvironment(), e2etest.NewEnvironment(), e2etest.NewEnvironment()
	console.apps = []map[string]any{
		listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true), console.environment("Staging", &staging, true),
			console.environment("Preview", &preview, false)),
		listedApp("app-billing", "billing", "E2E", console.environment("Development", &billing, true)),
		listedApp("app-legacy", "legacy", "SSE", console.environment("Development", nil, false)),
	}
	console.vault.Add("app-orders", "Development",
		development.Secret("s-host", "/", "HOST", "db.internal", "config"),
		development.Secret("s-password", "/", "PASSWORD", "p4ss-live-value", "secret"),
		development.Secret("s-plain", "/", "PLAIN", "no references", "config"),
		development.Secret("s-dsn", "/", "DSN", "postgres://${PASSWORD}@${HOST}/app", "config"),
		development.Secret("s-staging", "/", "STAGING_URL", "${staging.URL}", "config"),
		development.Secret("s-staging-host", "/", "STAGING_HOST", "${staging.HOST}", "secret"),
		development.Secret("s-nested", "/", "NESTED", "${Staging.CHAIN}", "secret"),
		development.Secret("s-billing", "/", "BILLING", "key=${billing::development.API_KEY}", "secret"),
		development.Secret("s-legacy", "/", "LEGACY", "${legacy::Development.CHAIN}", "secret"),
		development.Secret("s-folder", "/", "FOLDER", "${backend/DEEP}", "secret"),
		development.Secret("s-cycle-a", "/", "CYCLE_A", "${CYCLE_B}", "secret"),
		development.Secret("s-cycle-b", "/", "CYCLE_B", "x${CYCLE_A}", "secret"),
		development.Secret("s-missing", "/", "MISSING", "${NOPE}|${staging.NOPE}", "secret"),
		development.Secret("s-forbidden", "/", "FORBIDDEN", "${production.KEY}", "secret"),
		development.Secret("s-forbidden-too", "/", "FORBIDDEN_TOO", "${production.OTHER}", "secret"),
		development.Secret("s-write-only", "/", "WRITE_ONLY", "${preview.KEY}", "secret"),
		development.Secret("s-slashes", "/", "SLASHES", "${backend//api/TOKEN}|${///HOST}", "secret"),
		development.Secret("s-mixed-case", "/", "MIXED_CASE", "${PASSWORD}", "Config"),
		development.Secret("s-spaced", "/", "SPACED", "${HOST}", " config "),
		development.Secret("s-unknown", "/", "UNKNOWN_APP", "${nowhere::dev.KEY}", "secret"),
		development.Secret("s-invalid", "/", "INVALID", "${billing::KEY}", "secret"),
		development.Secret("s-deep", "/backend", "DEEP", "dev-deep-value", "secret"),
		development.Secret("s-api-token", "/backend/api", "TOKEN", "dev-api-token", "secret"),
	)
	console.vault.Add("app-orders", "Preview", preview.Secret("p-key", "/", "KEY", "preview-value", "secret"))
	console.vault.Add("app-orders", "Staging",
		staging.Secret("t-url", "/", "URL", "https://staging.internal", "config"),
		staging.Secret("t-host", "/", "HOST", "staging-db.internal", "config"),
		staging.Secret("t-chain", "/", "CHAIN", "${URL}/${backend/DEEP}", "secret"),
		staging.Secret("t-deep", "/backend", "DEEP", "staging-deep-value", "secret"),
	)
	console.vault.Add("app-billing", "Development", billing.Secret("b-api", "/", "API_KEY", "billing-api-value", "secret"))
	console.plain["app-legacy/development"] = []map[string]any{
		{"id": "l-token", "key": "TOKEN", "value": "legacy-token-value", "path": "/", "tags": []string{}, "type": "secret"},
		{"id": "l-chain", "key": "CHAIN", "value": "${TOKEN}-suffix", "path": "/", "tags": []string{}, "type": "secret"},
	}
	return console
}

func TestAgentResolvesReferencesOfAnEndToEndEncryptedApp(t *testing.T) {
	console := referenceConsole(t)
	backend := console.backend()

	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders", EnvName: "development", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]sdk.SecretResult{}
	for _, secret := range secrets {
		got[secret.Key] = secret
	}
	for key, want := range map[string]string{
		"DSN":           "postgres://p4ss-live-value@db.internal/app",
		"STAGING_URL":   "https://staging.internal",
		"STAGING_HOST":  "staging-db.internal",
		"NESTED":        "https://staging.internal/staging-deep-value",
		"BILLING":       "key=billing-api-value",
		"LEGACY":        "legacy-token-value-suffix",
		"FOLDER":        "dev-deep-value",
		"CYCLE_A":       "${CYCLE_B}",
		"CYCLE_B":       "x${CYCLE_A}",
		"MISSING":       "${NOPE}|${staging.NOPE}",
		"FORBIDDEN":     "${production.KEY}",
		"FORBIDDEN_TOO": "${production.OTHER}",
		"WRITE_ONLY":    "${preview.KEY}",
		"SLASHES":       "dev-api-token|db.internal",
		"MIXED_CASE":    "p4ss-live-value",
		"SPACED":        "db.internal",
		"UNKNOWN_APP":   "${nowhere::dev.KEY}",
		"INVALID":       "${billing::KEY}",
		"PLAIN":         "no references",
	} {
		if got[key].Value != want {
			t.Fatalf("%s = %q, want %q", key, got[key].Value, want)
		}
	}
	// A config value made from references is handed out as a secret, however
	// its type is spelt; any other keeps its type.
	if got["DSN"].Type != "secret" || got["STAGING_URL"].Type != "secret" || got["PLAIN"].Type != "config" || got["HOST"].Type != "config" ||
		got["MIXED_CASE"].Type != "secret" || got["SPACED"].Type != "secret" {
		t.Fatalf("types: DSN %s, STAGING_URL %s, PLAIN %s, HOST %s, MIXED_CASE %s, SPACED %q", got["DSN"].Type, got["STAGING_URL"].Type,
			got["PLAIN"].Type, got["HOST"].Type, got["MIXED_CASE"].Type, got["SPACED"].Type)
	}

	// Each path a reference names is read once, and what the command read is
	// not read again. An environment the listing gives this Workflow no way
	// to read is not asked for: neither one it was not granted nor one it may
	// only write.
	reads := map[string]int{}
	for _, call := range console.vault.TakeCalls() {
		if call.Method != "GET" || call.Header.Get("KeyDigest") != "" {
			t.Fatalf("resolving sent %s with digest %q", call.Method, call.Header.Get("KeyDigest"))
		}
		reads[call.Query.Get("app_id")+"/"+strings.ToLower(call.Query.Get("env"))+call.Header.Get("Path")]++
	}
	want := map[string]int{
		"app-orders/development/": 1, "app-orders/development/backend": 1, "app-orders/development/backend/api": 1,
		"app-orders/staging/": 1, "app-orders/staging/backend": 1,
		"app-billing/development/": 1,
	}
	if len(reads) != len(want) {
		t.Fatalf("reads = %v", reads)
	}
	for environment, count := range want {
		if reads[environment] != count {
			t.Fatalf("reads = %v", reads)
		}
	}
	// A server-side encrypted environment is read as stored, where it always was.
	if plain := console.takePlainCalls(); len(plain) != 1 || plain[0] != "GET app_id=app-legacy&env=Development&path=%2F&raw=true" {
		t.Fatalf("plaintext calls = %v", plain)
	}

	// Asked for values as stored, nothing is resolved and nothing else is read.
	raw, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Keys: []string{"DSN"}, Raw: true})
	if err != nil || len(raw) != 1 || raw[0].Value != "postgres://${PASSWORD}@${HOST}/app" || raw[0].Type != "config" {
		t.Fatalf("raw = %+v, %v", len(raw), err)
	}
	if sealed, plain := console.vault.TakeCalls(), console.takePlainCalls(); len(sealed) != 1 || len(plain) != 0 {
		t.Fatalf("a raw read made %d end-to-end and %d plaintext calls", len(sealed), len(plain))
	}

	// One key read by its digest still resolves against the rest of its environment.
	one, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Keys: []string{"DSN"}})
	if err != nil || len(one) != 1 || one[0].Value != "postgres://p4ss-live-value@db.internal/app" {
		t.Fatalf("one key = %d secrets, %v", len(one), err)
	}
}

// With FailOnReferenceResolutionError a reference that does not resolve is an
// error, as it is in the SDK; a cycle is one whenever it is met.
func TestAgentReferenceFailuresAreErrorsWhenAsked(t *testing.T) {
	console := referenceConsole(t)
	backend := console.backend()
	for key, want := range map[string]string{
		"CYCLE_A":     "failed to resolve references in key CYCLE_A: circular reference detected: ${CYCLE_B}",
		"MISSING":     `failed to resolve references in key MISSING: reference ${NOPE} could not be resolved: key "NOPE" not found in app "orders" env "Development" path "/"`,
		"FORBIDDEN":   `failed to resolve references in key FORBIDDEN: failed to fetch referenced secrets for app "orders" env "production": This Workflow has no access`,
		"WRITE_ONLY":  `failed to resolve references in key WRITE_ONLY: failed to fetch referenced secrets for app "orders" env "Preview": This Workflow may write the secrets of orders (Preview) but not read them`,
		"UNKNOWN_APP": `failed to resolve references in key UNKNOWN_APP: failed to fetch referenced secrets for app "nowhere" env "dev": No app named "nowhere"`,
		"INVALID":     "failed to resolve references in key INVALID: failed to resolve reference ${billing::KEY}: invalid reference 'billing::KEY': cross-app references must specify an environment",
	} {
		secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Keys: []string{key}, FailOnReferenceResolutionError: true})
		if err == nil || !strings.HasPrefix(err.Error(), want) || secrets != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Keys: []string{"NESTED"}, FailOnReferenceResolutionError: true})
	if err != nil || len(secrets) != 1 || secrets[0].Value != "https://staging.internal/staging-deep-value" {
		t.Fatalf("a reference that resolves: %v", err)
	}
}

func TestParseReferenceReadsTheSDKsGrammar(t *testing.T) {
	tests := map[string]struct {
		app      string
		crossApp bool
		env      string
		path     string
		key      string
		invalid  bool
	}{
		"KEY":                    {env: "current", path: "/", key: "KEY"},
		"staging.KEY":            {env: "staging", path: "/", key: "KEY"},
		"backend/KEY":            {env: "current", path: "/backend", key: "KEY"},
		"/backend/payments/KEY":  {env: "current", path: "/backend/payments", key: "KEY"},
		"staging.backend/KEY":    {env: "staging", path: "/backend", key: "KEY"},
		"billing::prod.KEY":      {app: "billing", crossApp: true, env: "prod", path: "/", key: "KEY"},
		"billing::prod.a/b/KEY":  {app: "billing", crossApp: true, env: "prod", path: "/a/b", key: "KEY"},
		"my app::prod.KEY":       {app: "my app", crossApp: true, env: "prod", path: "/", key: "KEY"},
		"staging.KEY.WITH.DOTS":  {env: "staging", path: "/", key: "KEY.WITH.DOTS"},
		"billing::KEY":           {invalid: true},
		"billing::.KEY":          {invalid: true},
		"::prod.KEY":             {crossApp: true, env: "prod", path: "/", key: "KEY"},
		"backend/staging.v2/KEY": {env: "backend/staging", path: "/v2", key: "KEY"},
		"a//b/KEY":               {env: "current", path: "/a/b", key: "KEY"},
		"backend//KEY":           {env: "current", path: "/backend", key: "KEY"},
		"///KEY":                 {env: "current", path: "/", key: "KEY"},
	}
	for reference, want := range tests {
		app, crossApp, env, path, key, err := parseReference(reference, "current")
		if (err != nil) != want.invalid {
			t.Fatalf("%s: %v", reference, err)
		}
		if err == nil && (app != want.app || crossApp != want.crossApp || env != want.env || path != want.path || key != want.key) {
			t.Fatalf("%s = app %q (%t) env %q path %q key %q", reference, app, crossApp, env, path, key)
		}
	}
}

// What one read spends on references is bounded: a reference past a limit is
// left as written, and is an error only when asked.
func TestAgentReferenceResolutionIsBounded(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true))}
	stored := []e2etest.Secret{
		development.Secret("s-host", "/", "HOST", "db", "config"),
		development.Secret("s-many", "/", "MANY", strings.Repeat("${HOST}", maxReferenceLookups+50), "secret"),
		development.Secret("s-double-0", "/", "DOUBLE_0", "x", "secret"),
	}
	chain := func(name string, below int) {
		for index := 0; index < below; index++ {
			stored = append(stored, development.Secret("", "/", fmt.Sprintf("%s_%d", name, index), fmt.Sprintf("${%s_%d}", name, index+1), "secret"))
		}
		stored = append(stored, development.Secret("", "/", fmt.Sprintf("%s_%d", name, below), "end", "secret"))
	}
	// The Console follows 24 secrets below the one it reads, and no more.
	chain("SHALLOW", maxReferenceDepth-1)
	chain("DEEP", maxReferenceDepth)
	for level := 1; level <= 20; level++ {
		twice := strings.Repeat(fmt.Sprintf("${DOUBLE_%d}", level-1), 2)
		stored = append(stored, development.Secret("", "/", fmt.Sprintf("DOUBLE_%d", level), twice, "secret"))
	}
	wide, unread := "", ""
	for index := 0; index < maxReferenceReads+50; index++ {
		stored = append(stored, development.Secret("", fmt.Sprintf("/p%d", index), "K", "v", "config"))
		wide += fmt.Sprintf("${p%d/K}", index)
		if index >= maxReferenceReads {
			unread += fmt.Sprintf("${p%d/K}", index)
		}
	}
	stored = append(stored, development.Secret("s-wide", "/", "WIDE", wide, "secret"))
	for index := range stored {
		if stored[index].ID == "" {
			stored[index].ID = fmt.Sprintf("s-%d", index)
		}
	}
	console.vault.Add("app-orders", "Development", stored...)
	backend := console.backend()
	read := func(key string, strict bool) (string, error) {
		secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Keys: []string{key}, FailOnReferenceResolutionError: strict})
		if err != nil {
			return "", err
		}
		return secrets[0].Value, nil
	}

	if value, err := read("SHALLOW_0", false); err != nil || value != "end" {
		t.Fatalf("a chain the Console follows = %q, %v", value, err)
	}
	if value, err := read("DEEP_0", false); err != nil || value != fmt.Sprintf("${DEEP_%d}", maxReferenceDepth) {
		t.Fatalf("a chain one secret too long = %q, %v", value, err)
	}
	if _, err := read("DEEP_0", true); err == nil || !strings.Contains(err.Error(), "a chain of references holds at most 25 secrets") {
		t.Fatalf("a chain one secret too long, when asked: %v", err)
	}

	if value, err := read("MANY", false); err != nil || value != strings.Repeat("db", maxReferenceLookups)+strings.Repeat("${HOST}", 50) {
		t.Fatalf("more references than one read resolves = %d bytes, %v", len(value), err)
	}
	if _, err := read("MANY", true); err == nil || !strings.Contains(err.Error(), "one call resolves at most 10000 references") {
		t.Fatalf("more references than one read resolves, when asked: %v", err)
	}
	// References that double at each of 20 levels would resolve to a million values.
	if value, err := read("DOUBLE_20", false); err != nil || strings.Count(value, "x") > maxReferenceLookups || len(value) > 1<<18 {
		t.Fatalf("doubling references = %d bytes, %v", len(value), err)
	}

	console.vault.TakeCalls()
	if value, err := read("WIDE", false); err != nil || value != strings.Repeat("v", maxReferenceReads)+unread {
		t.Fatalf("more paths than one read reads = %q, %v", value, err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1+maxReferenceReads {
		t.Fatalf("%d calls for one read", len(calls))
	}
	if _, err := read("WIDE", true); err == nil || !strings.Contains(err.Error(), "one call reads at most 100 referenced paths") {
		t.Fatalf("more paths than one read reads, when asked: %v", err)
	}
}
