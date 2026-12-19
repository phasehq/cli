package phase

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/agentapi/e2etest"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
)

// referenceConsole holds an end-to-end encrypted app with two environments the
// Workflow may read, one it may only write and one it was not granted, a
// second end-to-end encrypted app, a server-side encrypted one with an
// environment it may read and one listed without a key, and a server-side
// encrypted one whose grant blocks reads. Its secrets refer to each other.
func referenceConsole(t *testing.T) *encryptedConsole {
	t.Helper()
	console := newEncryptedConsole(t)
	development, staging, billing, preview := e2etest.NewEnvironment(), e2etest.NewEnvironment(), e2etest.NewEnvironment(), e2etest.NewEnvironment()
	platform, shop := e2etest.NewEnvironment(), e2etest.NewEnvironment()
	console.apps = []map[string]any{
		listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true), console.environment("Staging", &staging, true),
			console.environment("Preview", &preview, false)),
		listedApp("app-billing", "billing", "E2E", console.environment("Development", &billing, true)),
		listedApp("app-platform", "platform", "SSE", console.environment("Development", &platform, true), console.environment("Staging", nil, false)),
		listedAppWithAccess("app-shop", "shop", "SSE", "block", console.environment("Production", &shop, false)),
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
		development.Secret("s-platform", "/", "PLATFORM", "${platform::Development.CHAIN}", "secret"),
		development.Secret("s-platform-keyless", "/", "PLATFORM_KEYLESS", "${platform::Staging.TOKEN}", "secret"),
		development.Secret("s-shop", "/", "SHOP", "${shop::Production.STRIPE_KEY}", "secret"),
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
	console.vault.Add("app-platform", "Development",
		platform.Secret("l-token", "/", "TOKEN", "platform-token-value", "secret"),
		platform.Secret("l-chain", "/", "CHAIN", "${TOKEN}-suffix", "secret"),
	)
	console.vault.Add("app-platform", "Staging")
	console.vault.Add("app-shop", "Production", shop.Secret("p-stripe", "/", "STRIPE_KEY", "stripe-live-value", "secret"))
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
		"DSN":              "postgres://p4ss-live-value@db.internal/app",
		"STAGING_URL":      "https://staging.internal",
		"STAGING_HOST":     "staging-db.internal",
		"NESTED":           "https://staging.internal/staging-deep-value",
		"BILLING":          "key=billing-api-value",
		"PLATFORM":         "platform-token-value-suffix",
		"PLATFORM_KEYLESS": "${platform::Staging.TOKEN}",
		"SHOP":             "${shop::Production.STRIPE_KEY}",
		"FOLDER":           "dev-deep-value",
		"CYCLE_A":          "${CYCLE_B}",
		"CYCLE_B":          "x${CYCLE_A}",
		"MISSING":          "${NOPE}|${staging.NOPE}",
		"FORBIDDEN":        "${production.KEY}",
		"FORBIDDEN_TOO":    "${production.OTHER}",
		"WRITE_ONLY":       "${preview.KEY}",
		"SLASHES":          "dev-api-token|db.internal",
		"MIXED_CASE":       "p4ss-live-value",
		"SPACED":           "db.internal",
		"UNKNOWN_APP":      "${nowhere::dev.KEY}",
		"INVALID":          "${billing::KEY}",
		"PLAIN":            "no references",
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
	// to read is not asked for: one it was not granted, one it may only
	// write, one whose grant blocks reads, and one it holds no key for. A
	// server-side encrypted app is read the same way.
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
		"app-billing/development/": 1, "app-platform/development/": 1,
	}
	if len(reads) != len(want) {
		t.Fatalf("reads = %v", reads)
	}
	for environment, count := range want {
		if reads[environment] != count {
			t.Fatalf("reads = %v", reads)
		}
	}
	if plain := console.takePlainCalls(); len(plain) != 0 {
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
		"CYCLE_A":          "failed to resolve references in key CYCLE_A: circular reference detected: ${CYCLE_B}",
		"MISSING":          `failed to resolve references in key MISSING: reference ${NOPE} could not be resolved: key "NOPE" not found in app "orders" env "Development" path "/"`,
		"FORBIDDEN":        `failed to resolve references in key FORBIDDEN: failed to fetch referenced secrets for app "orders" env "production": This Workflow has no access`,
		"WRITE_ONLY":       `failed to resolve references in key WRITE_ONLY: failed to fetch referenced secrets for app "orders" env "Preview": This Workflow may write the secrets of orders (Preview) but not read them`,
		"UNKNOWN_APP":      `failed to resolve references in key UNKNOWN_APP: failed to fetch referenced secrets for app "nowhere" env "dev": No app named "nowhere"`,
		"SHOP":             `failed to resolve references in key SHOP: failed to fetch referenced secrets for app "shop" env "Production": This Workflow may write the secrets of shop (Production) but not read them`,
		"PLATFORM_KEYLESS": `failed to resolve references in key PLATFORM_KEYLESS: failed to fetch referenced secrets for app "platform" env "Staging": This Agent holds no key for the secrets of platform (Staging)`,
		"INVALID":          "failed to resolve references in key INVALID: failed to resolve reference ${billing::KEY}: invalid reference 'billing::KEY': cross-app references must specify an environment",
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

// What one read spends on references is bounded.
func TestAgentReferenceResolutionIsBounded(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true))}
	stored := []e2etest.Secret{
		development.Secret("s-host", "/", "HOST", "db", "config"),
		development.Secret("s-repeated", "/", "REPEATED", strings.Repeat("${HOST}", maxReferenceLookups+50), "secret"),
		development.Secret("s-many", "/", "MANY", distinctReferences(maxReferenceLookups+50), "secret"),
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
	wide := ""
	for index := 0; index < maxReferenceReads+50; index++ {
		stored = append(stored, development.Secret("", fmt.Sprintf("/p%d", index), "K", "v", "config"))
		wide += fmt.Sprintf("${p%d/K}", index)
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

	if _, err := read("MANY", false); err == nil || !strings.Contains(err.Error(), "one call resolves at most 10000 references") {
		t.Fatalf("more references than one read resolves: %v", err)
	}
	// A reference visited again is not followed again.
	if value, err := read("REPEATED", false); err != nil || value != strings.Repeat("db", maxReferenceLookups+50) {
		t.Fatalf("one reference held many times: %.40q, %v", value, err)
	}
	if value, err := read("DOUBLE_20", false); err != nil || value != strings.Repeat("x", 1<<20) {
		t.Fatalf("references that double at each level: %.40q, %v", value, err)
	}

	console.vault.TakeCalls()
	if _, err := read("WIDE", false); err == nil || !strings.Contains(err.Error(), "one call reads at most 100 referenced paths") {
		t.Fatalf("more paths than one read reads: %v", err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1+maxReferenceReads {
		t.Fatalf("%d calls for one read", len(calls))
	}
}

func distinctReferences(count int) string {
	var references strings.Builder
	for index := 0; index < count; index++ {
		fmt.Fprintf(&references, "${K_%d}", index)
	}
	return references.String()
}

func wholeEnvironment(t *testing.T, values ...string) (*encryptedConsole, func() ([]sdk.SecretResult, error)) {
	t.Helper()
	console := newEncryptedConsole(t)
	development, staging := e2etest.NewEnvironment(), e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E",
		console.environment("Development", &development, true), console.environment("Staging", &staging, true))}
	var stored []e2etest.Secret
	for index := 0; index < len(values); index += 2 {
		stored = append(stored, development.Secret(fmt.Sprintf("s-%d", index), "/", values[index], values[index+1], "secret"))
	}
	console.vault.Add("app-orders", "Development", stored...)
	console.vault.Add("app-orders", "Staging", staging.Secret("t-url", "/", "URL", "https://staging.internal", "config"))
	backend := console.backend()
	return console, func() ([]sdk.SecretResult, error) {
		return backend.Get(sdk.GetOptions{AppID: "app-orders", Path: "/"})
	}
}

func TestAgentNeverReadsAResolvedValueAsAReference(t *testing.T) {
	console, read := wholeEnvironment(t,
		"API_KEY", "live-value-0123456789",
		"ZZ_OPEN", "${",
		"ZZ_W", "${ZZ_OPEN}${API_KEY}/K}",
		"ZZ_Z", "${ZZ_W}",
		"ZZ_Y", "${ZZ_OPEN}staging.${API_KEY}}",
		"ZZ_X", "${ZZ_Y}",
	)
	secrets, err := read()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, secret := range secrets {
		values[secret.Key] = secret.Value
	}
	if values["ZZ_Z"] != "${live-value-0123456789/K}" || values["ZZ_X"] != "${staging.live-value-0123456789}" {
		t.Fatalf("resolved values = %q, %q", values["ZZ_Z"], values["ZZ_X"])
	}
	for _, call := range console.vault.TakeCalls() {
		if sent := call.Path + call.Query.Encode() + fmt.Sprint(call.Header) + call.Body; strings.Contains(sent, "live-value") {
			t.Fatalf("a value was sent to the Console: %s %s", call.Method, call.Path)
		}
	}
}

func TestAgentReferenceLimitsFailAWholeRead(t *testing.T) {
	_, read := wholeEnvironment(t,
		"HOST", "db",
		"BANNER", distinctReferences(maxReferenceLookups+1),
		"DSN", "postgres://${HOST}/app",
	)
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "one call resolves at most 10000 references") {
		t.Fatalf("a read past the lookup limit: %v", err)
	}

	doubling := []string{"D_0", strings.Repeat("x", 1<<10)}
	for level := 1; level <= 16; level++ {
		doubling = append(doubling, fmt.Sprintf("D_%d", level), strings.Repeat(fmt.Sprintf("${D_%d}", level-1), 2))
	}
	_, read = wholeEnvironment(t, doubling...)
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "one call resolves at most 16 MiB of referenced values") {
		t.Fatalf("a read past the size limit: %v", err)
	}

	var repeated []string
	for link := 0; link < 22; link++ {
		repeated = append(repeated, fmt.Sprintf("C_%d", link), fmt.Sprintf("${MANY}${C_%d}", link+1))
	}
	repeated = append(repeated, "MANY", strings.Repeat("${EMPTY}", 60_000), "EMPTY", "")
	_, read = wholeEnvironment(t, repeated...)
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "one call looks up references at most 1000000 times") {
		t.Fatalf("a read past the call limit: %v", err)
	}
}

// A reference is followed once however many values hold it, so a server-side
// encrypted app the Console resolved before reads here too, in any row order.
func TestAgentFollowsASharedReferenceOnce(t *testing.T) {
	console := newEncryptedConsole(t)
	development, staging := e2etest.NewEnvironment(), e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-shop", "shop", "SSE",
		console.environment("Development", &development, true), console.environment("Staging", &staging, true))}
	var stored []e2etest.Secret
	for index := 0; index < 2000; index++ {
		stored = append(stored, development.Secret(fmt.Sprintf("s-svc-%d", index), "/", fmt.Sprintf("SVC_%d_URL", index), "${DSN}|${staging.DSN}", "secret"))
	}
	stored = append(stored,
		development.Secret("s-dsn", "/", "DSN", "${HOST}:${PORT}/${DB}", "secret"),
		development.Secret("s-host", "/", "HOST", "db", "config"),
		development.Secret("s-port", "/", "PORT", "5432", "config"),
		development.Secret("s-db", "/", "DB", "app", "config"))
	console.vault.Add("app-shop", "Development", stored...)
	console.vault.Add("app-shop", "Staging",
		staging.Secret("t-dsn", "/", "DSN", "${HOST}:${PORT}/${DB}", "secret"),
		staging.Secret("t-host", "/", "HOST", "staging-db", "config"),
		staging.Secret("t-port", "/", "PORT", "5432", "config"),
		staging.Secret("t-db", "/", "DB", "app", "config"))

	secrets, err := console.backend().Get(sdk.GetOptions{AppID: "app-shop", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.HasPrefix(secret.Key, "SVC_") && secret.Value != "db:5432/app|staging-db:5432/app" {
			t.Fatalf("%s = %q", secret.Key, secret.Value)
		}
	}
}

func TestAgentReferenceToAnEnvironmentThatFailsIsAnError(t *testing.T) {
	console, read := wholeEnvironment(t, "STAGING_URL", "${staging.URL}")
	if secrets, err := read(); err != nil || secrets[0].Value != "https://staging.internal" {
		t.Fatalf("a reference that resolves: %v, %v", secrets, err)
	}
	for status, fails := range map[int]bool{http.StatusInternalServerError: true, http.StatusTooManyRequests: true, http.StatusForbidden: false} {
		console.vault.Refuse = func(r *http.Request) (int, string) {
			if strings.EqualFold(r.URL.Query().Get("env"), "staging") {
				return status, `{"error":"no"}`
			}
			return 0, ""
		}
		secrets, err := read()
		switch {
		case fails && (err == nil || !strings.Contains(err.Error(), "could not be read")):
			t.Fatalf("%d: %v", status, err)
		case !fails && (err != nil || secrets[0].Value != "${staging.URL}"):
			t.Fatalf("%d: %v, %v", status, secrets, err)
		}
	}
}

func TestAgentDoesNotWriteAReferenceItCannotRead(t *testing.T) {
	console := referenceConsole(t)
	backend := console.backend()
	create := func(value string) error {
		return backend.Create(sdk.CreateOptions{AppID: "app-orders", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: value}}})
	}
	update := func(value string) error {
		return backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "PLAIN", Value: value})
	}
	many := ""
	for index := 0; index <= maxWrittenReferences; index++ {
		many += fmt.Sprintf("${K_%d}", index)
	}
	for value, code := range map[string]string{
		"${preview.KEY}":            "agent_reference_not_readable",
		"${production.KEY}":         "agent_reference_not_readable",
		"x${nowhere::dev.KEY}":      "agent_reference_not_readable",
		"${billing::KEY}":           "agent_reference_not_readable",
		"${HOST}-${production.KEY}": "agent_reference_not_readable",
		// Server-side encrypted apps: listed, but its grant blocks reads, or
		// listed without a key.
		"${shop::Production.STRIPE_KEY}": "agent_reference_not_readable",
		"${platform::Staging.TOKEN}":     "agent_reference_not_readable",
		many:                             "agent_too_many_references",
	} {
		console.vault.TakeCalls()
		for name, write := range map[string]func(string) error{"create": create, "update": update} {
			var refusal *agentapi.AppSecretsError
			if err := write(value); !errors.As(err, &refusal) || refusal.Code != code {
				t.Fatalf("%s %.40q: %v", name, value, err)
			}
		}
		if calls := console.vault.TakeCalls(); len(calls) != 0 {
			t.Fatalf("%.40q: %d calls were made", value, len(calls))
		}
	}
	for _, value := range []string{"${HOST}", "${staging.URL}/${backend/DEEP}", "${billing::development.API_KEY}", "${platform::Development.TOKEN}", "plain"} {
		if err := update(value); err != nil {
			t.Fatalf("update %q: %v", value, err)
		}
	}
	// A write to a server-side encrypted app is checked here as well.
	console.vault.TakeCalls()
	var refusal *agentapi.AppSecretsError
	err := backend.Create(sdk.CreateOptions{AppID: "app-platform", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "${shop::Production.STRIPE_KEY}${orders::Staging.URL}"}}})
	if !errors.As(err, &refusal) || refusal.Code != "agent_reference_not_readable" || len(console.vault.TakeCalls()) != 0 ||
		refusal.Message != "A value refers to a secret in an environment this Agent cannot read." {
		t.Fatalf("a write to a server-side encrypted app: %v", err)
	}
	// The Console cannot follow a reference into an end-to-end encrypted app to
	// check it, even one this Agent may read.
	err = backend.Create(sdk.CreateOptions{AppID: "app-platform", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "${CHAIN}/${orders::Staging.URL}"}}})
	if !errors.As(err, &refusal) || refusal.Code != "agent_reference_not_readable" || len(console.vault.TakeCalls()) != 0 ||
		refusal.Message != "A value in platform cannot refer to orders (Staging). The secrets of orders are end-to-end encrypted, so the Console cannot check this reference." {
		t.Fatalf("a write to a server-side encrypted app: %v", err)
	}
	if err := backend.Create(sdk.CreateOptions{AppID: "app-platform", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "${CHAIN}/${platform::Development.TOKEN}"}}}); err != nil {
		t.Fatalf("a write to a server-side encrypted app: %v", err)
	}
	if plain := console.takePlainCalls(); len(plain) != 0 {
		t.Fatalf("plaintext calls = %v", plain)
	}
}
