package censor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The url-password rule: the password in scheme://user:password@host is
// replaced, alone and with no keyword near it, when it is strong in the terms
// the keyword rule has for a value. Every password that is replaced here is
// made at run time, and every URL is put together from its pieces, so no file
// holds anything shaped like a live connection string.

// urlWith writes a URL with a user and a password in it.
func urlWith(scheme, user, password, rest string) string {
	return scheme + "://" + user + ":" + password + "@" + rest
}

// hexPassword is 64 hex digits, as a generated database password often is,
// with a letter and a digit among them and random enough for min_entropy.
func hexPassword(t testing.TB) string {
	return fresh(t, func() string {
		for {
			if value := randomHex(t, 32); plausibleSecret([]byte(value)) && entropy(value) >= 3.6 {
				return value
			}
		}
	})
}

// mixedPassword is 24 letters of both cases and digits.
func mixedPassword(t testing.TB) string {
	for {
		value := opaque(t, 24)
		if strings.ToLower(value) != value && strings.ToUpper(value) != value {
			return value
		}
	}
}

// urlPasswordOnly applies the one rule, so that what a test sees is that
// rule's doing and no other's.
func urlPasswordOnly(t testing.TB, ix *Index, text string) (string, []Finding) {
	t.Helper()
	only, err := DefaultRules().Only("url-password")
	if err != nil {
		t.Fatal(err)
	}
	out, report := ix.RedactWith([]byte(text), ScanOptions{Rules: only})
	return string(out), report.Findings
}

func TestAURLPasswordIsReplacedAlone(t *testing.T) {
	hexValue, mixed := hexPassword(t), mixedPassword(t)
	// A password with '#', '@', '/' and '!' in it, written as a URL writes them.
	encoded := mixed[:6] + "%23" + mixed[6:12] + "%40" + mixed[12:18] + "%2F" + mixed[18:] + "%21"
	database := urlWith("postgres", "app", mixed, "db.internal:5432/app")
	for name, tc := range map[string]struct{ text, secret string }{
		// What the rule was written for. The host says "example": it is the
		// password the ignore lists are asked about, and nothing else of the URL.
		"64 hex digits, in a sentence": {"is this " + urlWith("postgresql", "app_user", hexValue, "db.example-host.internal:5432/telemetry") + " correct?", hexValue},
		"mongodb+srv":                  {urlWith("mongodb+srv", "orders", mixed, "cluster0.ab1cd.mongodb.net/orders?retryWrites=true&w=majority"), mixed},
		"redis":                        {"REDIS_URL=" + urlWith("redis", "default", mixed, "cache.internal:6379/0"), mixed},
		"redis with no user":           {urlWith("rediss", "", mixed, "cache.internal:6380"), mixed},
		"mysql":                        {"mysql --uri " + urlWith("mysql", "root", mixed, "127.0.0.1:3306/orders") + " -e 'select 1'", mixed},
		"amqps":                        {"broker: " + urlWith("amqps", "orders", mixed, "mq.internal:5671/orders"), mixed},
		"amqp, at the end of a line":   {urlWith("amqp", "orders", mixed, "mq.internal") + "\n", mixed},
		"https":                        {"curl -fsSL " + urlWith("https", "ci", mixed, "artifacts.internal/build/42.tgz") + " -o build.tgz", mixed},
		"http, an address as the user": {"export HTTP_PROXY=" + urlWith("http", "first.last@corp.io", mixed, "proxy.corp.io:8080"), mixed},
		"a scheme of any other name":   {urlWith("clickhouse+native", "reader", hexValue, "ch.internal:9440/default"), hexValue},
		"percent-encoded":              {"is this " + urlWith("postgres", "app", encoded, "db.internal/app") + " right", encoded},
		"an @ in the password":         {urlWith("postgres", "app", mixed[:4]+"@"+mixed[4:], "db.internal/app"), mixed[:4] + "@" + mixed[4:]},
		"in a JSON string":             {`{"database":{"url":"` + database + `","pool":10}}`, mixed},
		"in a JSON string in a string": {`{"stdout":"{\"url\":\"` + database + `\"}"}`, mixed},
		"in a code fence":              {"Here is the config:\n\n```env\nDATABASE_URL=" + database + "\nPORT=8080\n```\n", mixed},
		"in brackets":                  {"the replica (" + database + ") lags", mixed},
		"at the start of the text":     {database, mixed},
	} {
		t.Run(name, func(t *testing.T) {
			ix := build(t)
			want := strings.Replace(tc.text, tc.secret, "ph:url_password:1", 1)
			out, findings := scanned(t, ix, tc.text)
			if out != want {
				t.Fatalf("got  %q\nwant %q", out, want)
			}
			if len(findings) != 1 || findings[0].Rule != "url-password" || findings[0].Label != "url_password" || findings[0].Action != actionRedact || findings[0].Score != 50 {
				t.Fatalf("findings %+v, want one of url-password at 50", findings)
			}
			// What it wrote is no password to it.
			if again, findings := scanned(t, ix, out); again != out || len(findings) != 0 {
				t.Fatalf("a second pass: %q %+v", again, findings)
			}
			// As a tool result in a request it is the same finding.
			result := apply(ix, modelRequest(tc.text))
			if bytes.Contains(result.Out, []byte(tc.secret)) || !json.Valid(result.Out) || len(result.Rules) != 1 || result.Rules[0].Rule != "url-password" || result.Rules[0].Placeholder != "ph:url_password:1" {
				t.Fatalf("in a request: %+v", result.Rules)
			}
		})
	}

	// As the whole of a JSON value, under a key that is no keyword.
	ix := build(t)
	body, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": map[string]any{"url": database, "replicas": []string{database}, "pool": 10}}}})
	result := apply(ix, body)
	var decoded struct {
		Messages []struct {
			Content struct {
				URL      string   `json:"url"`
				Replicas []string `json:"replicas"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(result.Out, &decoded); err != nil {
		t.Fatal(err)
	}
	want := urlWith("postgres", "app", "ph:url_password:1", "db.internal:5432/app")
	if len(result.Rules) != 2 || result.Rules[0].Path != "/messages/0/content/replicas/0" && result.Rules[0].Path != "/messages/0/content/url" ||
		decoded.Messages[0].Content.URL != want || decoded.Messages[0].Content.Replicas[0] != want {
		t.Fatalf("as JSON values: %+v\n%s", result.Rules, result.Out)
	}

	// Two in one text are two findings, and the same password is the same
	// placeholder wherever it is.
	ix = build(t)
	primary, replica := urlWith("postgresql", "app_user", hexValue, "db-1.internal:5432/app"), urlWith("mysql", "root", mixed, "127.0.0.1/db")
	text := "primary " + primary + " and replica " + replica + ", then the primary again: " + primary + "."
	out, findings := scanned(t, ix, text)
	want = strings.NewReplacer(hexValue, "ph:url_password:1", mixed, "ph:url_password:2").Replace(text)
	if out != want || len(findings) != 3 || findings[0].Placeholder != findings[2].Placeholder || findings[0].Placeholder == findings[1].Placeholder {
		t.Fatalf("two URLs:\n got %q\nwant %q\n%+v", out, want, findings)
	}
	matches := ix.Find([]byte(text))
	if len(matches) != 3 || text[matches[0].Start:matches[0].End] != hexValue || text[matches[1].Start:matches[1].End] != mixed || text[matches[2].Start:matches[2].End] != hexValue {
		t.Fatalf("Find: %+v", matches)
	}
}

// Nothing here is a password worth replacing: a URL with none, a stand-in, a
// template or a reference, an address further along the line, a documentation
// value. The rule takes none of them, alone, in a sentence, in a code fence or
// in a request.
func TestAURLWithNoStrongPasswordIsLeftAlone(t *testing.T) {
	mixed, letters := mixedPassword(t), randomString(t, asciiLetters, 24)
	short := fresh(t, func() string { return "Q" + randomString(t, alnum, 13) + "7" })
	cases := []struct {
		name, text string
		// Set where the keyword rule takes something of the text, as it did
		// before this rule was written: what the test holds this rule to there
		// is that it takes nothing itself.
		keywordRule bool
	}{
		// No password.
		{name: "a user and no password", text: "https://user@host/x"},
		{name: "a port", text: "http://localhost:3000"},
		{name: "a port, and an @ in the path", text: "http://host:8080/a@b"},
		{name: "a scoped package", text: "https://registry.npmjs.org/@scope/pkg"},
		{name: "an scp-style remote", text: "git@github.com:org/repo.git"},
		{name: "an ssh remote", text: "ssh://git@github.com/org/repo.git"},
		{name: "an ssh remote with a port", text: "ssh://git@github.com:2222/org/repo.git"},
		// Weak or stand-in passwords.
		{name: "postgres:postgres", text: urlWith("postgres", "postgres", "postgres", "localhost:5432/app")},
		{name: "root:root", text: urlWith("mysql", "root", "root", "127.0.0.1/db")},
		{name: "default:password", text: urlWith("redis", "default", "password", "redis:6379")},
		{name: "user:pass", text: urlWith("postgres", "user", "pass", "db/app")},
		{name: "guest:guest", text: urlWith("amqp", "guest", "guest", "rabbit:5672/")},
		{name: "15 characters", text: urlWith("postgres", "app", short, "db.internal:5432/app")},
		{name: "letters and no digit", text: urlWith("postgres", "app", letters, "db.internal:5432/app")},
		{name: "digits and no letter", text: urlWith("postgres", "app", "4829133761204829", "db.internal:5432/app")},
		{name: "two characters, repeated", text: urlWith("postgres", "app", "a1a1a1a1a1a1a1a1a1a1", "db.internal:5432/app")},
		{name: "starred out", text: urlWith("postgres", "app", "****************", "db.internal:5432/app")},
		// Templates and references.
		{name: "a braced variable", text: urlWith("postgres", "user", "${DB_PASSWORD}", "host/db")},
		{name: "a shell variable", text: urlWith("postgres", "user", "$DB_PASSWORD", "host/db")},
		{name: "a longer shell variable, with a digit", text: urlWith("postgres", "user", "$POSTGRES_DB_PASSWORD_V2", "host/db")},
		{name: "a longer braced variable, with a digit", text: urlWith("postgres", "user", "${POSTGRES_DB_PASSWORD_V2}", "host/db")},
		{name: "angle brackets", text: urlWith("mongodb+srv", "user", "<password>", "cluster0.mongodb.net"), keywordRule: true},
		{name: "a Helm value", text: urlWith("postgres", "user", "{{ .Values.password }}", "host/db")},
		{name: "a Helm value with no spaces", text: urlWith("postgres", "user", "{{.Values.postgresPassword2}}", "host/db")},
		{name: "a format verb", text: urlWith("postgresql", "user", "%s", "host/db")},
		{name: "format verbs throughout", text: urlWith("postgres", "%s", "%s", "%s:%d/%s")},
		{name: "a named format verb", text: urlWith("postgres", "user", "%(db_password_v2)s", "host/db")},
		{name: "braces throughout", text: urlWith("postgres", "{user}", "{password}", "{host}/db")},
		{name: "a template literal", text: "`" + urlWith("postgres", "${user}", "${password}", "${host}:5432/${db}") + "`"},
		{name: "capitals throughout", text: urlWith("postgres", "USER", "PASSWORD", "HOST:5432/DB")},
		{name: "in square brackets", text: urlWith("postgresql", "postgres", "[YOUR-PASSWORD-2024]", "db.abcdefghijklmnop.supabase.co:5432/postgres")},
		{name: "pieces of source code", text: `"postgres://user:" + password1234567890 + "@host/db"`},
		{name: "pieces of source code, close together", text: `"postgres://user:"+password1234567890+"@host/db"`},
		// An address, or user@host, after a URL: the '@' is found only before
		// white space, '/', '?' or '#'.
		{name: "an email address after a URL", text: "see http://localhost:3000 and mail bob@example.com"},
		{name: "an address after a comma", text: "docs at https://acme.io:8443/guide, ask ops@acme.io"},
		{name: "user@host after a URL", text: "the wiki is http://wiki.internal:8080 and the box is deploy@build-7f3a9c2e1b5d4a60.internal"},
		{name: "a strong run after white space", text: "http://localhost:3000 " + mixed + "@acme.io"},
		{name: "a strong run after a tab", text: "http://localhost:3000\t" + mixed + "@acme.io"},
		{name: "a strong run on the next line", text: "http://localhost:3000\n" + mixed + "@acme.io"},
		{name: "a strong run after a slash", text: "http://localhost:3000/" + mixed + "@acme.io"},
		{name: "a strong run in a query", text: "https://acme.io:8443?next=" + mixed + "@acme.io"},
		{name: "a strong run in a fragment", text: "https://acme.io:8443#" + mixed + "@acme.io"},
		{name: "a strong run after a quote", text: `"http://localhost:3000","` + mixed + `@acme.io"`},
		{name: "a strong run after a semicolon", text: "jdbc:sqlserver://orders.database.internal:1433;database=orders;user=" + mixed + "@orders;encrypt=true"},
		{name: "a strong run after a comma", text: "mongodb://db-1.internal:27017,db-2.internal:27017," + mixed + "@acme.io"},
		// What the ignore lists exempt, wherever in the password it is.
		{name: "example", text: urlWith("postgres", "app", "example-"+mixed, "db.internal/app")},
		{name: "changeme", text: urlWith("postgres", "app", mixed+"changeme", "db.internal/app")},
		{name: "CHANGEME", text: urlWith("postgres", "app", "CHANGEME"+mixed, "db.internal/app")},
		{name: "your-", text: urlWith("postgres", "app", "your-password-"+mixed, "db.internal/app")},
		{name: "placeholder", text: urlWith("postgres", "app", "placeholder1"+mixed, "db.internal/app")},
		{name: "redacted", text: urlWith("postgres", "app", "REDACTED-"+mixed, "db.internal/app")},
		{name: "MongoDB's documented password", text: urlWith("mongodb", "myDatabaseUser", "D1fficultP"+"%40ssw0rd", "mongodb0.example.com:27017/?authSource=admin")},
	}
	ix := build(t)
	for _, tc := range cases {
		for _, text := range []string{tc.text, "is this " + tc.text + " correct?", "```\n" + tc.text + "\n```\n"} {
			if out, findings := urlPasswordOnly(t, ix, text); out != text || len(findings) != 0 {
				t.Errorf("%s: the rule took %q: %+v", tc.name, text, findings)
			}
			out, findings := scanned(t, ix, text)
			result := apply(ix, modelRequest(text))
			for _, f := range append(findings, result.Rules...) {
				if f.Rule == "url-password" {
					t.Errorf("%s: among the other rules it took %q: %+v", tc.name, text, f)
				}
			}
			if tc.keywordRule {
				continue
			}
			if out != text || len(findings) != 0 {
				t.Errorf("%s: %q became %q: %+v", tc.name, text, out, findings)
			}
			if result.Changed || len(result.Rules) != 0 {
				t.Errorf("%s: %q was taken in a request: %+v", tc.name, text, result.Rules)
			}
		}
	}
}

// A password that has a rule of its own is replaced once, under that rule's
// label: the two rules see the same range, and the one that knows the format
// scores higher.
func TestAURLPasswordWithARuleOfItsOwnIsReplacedOnce(t *testing.T) {
	classic := checksummed(t, "ghp_")
	gitlab := fresh(t, func() string { return "glpat" + "-" + randomString(t, alnum, 19) + "7" })
	for name, tc := range map[string]struct {
		text, secret, rule, label string
		score                     int
		// The whole of what comes out, where nothing but the token goes.
		want string
	}{
		"a GitHub token": {text: "git clone " + urlWith("https", "deploy", classic, "github.com/acme/orders.git"), secret: classic, rule: "github-classic-token", label: "github_token", score: 80,
			want: "git clone " + urlWith("https", "deploy", "ph:github_token:1", "github.com/acme/orders.git")},
		"a GitLab token": {text: "origin\t" + urlWith("https", "ci", gitlab, "gitlab.com/acme/orders.git") + " (fetch)", secret: gitlab, rule: "gitlab-token", label: "gitlab_token", score: 60,
			want: "origin\t" + urlWith("https", "ci", "ph:gitlab_token:1", "gitlab.com/acme/orders.git") + " (fetch)"},
		// The user's name ends in a keyword here, so the keyword rule sees a
		// value after it as well, and goes on past the '@' as it always did.
		// Three rules, and still one placeholder.
		"a GitHub token under x-access-token": {text: urlWith("https", "x-access-token", classic, "github.com/acme/orders.git"), secret: classic, rule: "github-classic-token", label: "github_token", score: 110},
	} {
		ix := build(t)
		out, findings := scanned(t, ix, tc.text)
		if strings.Contains(out, tc.secret) || strings.Count(out, "ph:") != 1 || !strings.Contains(out, ":ph:"+tc.label+":1") || (tc.want != "" && out != tc.want) {
			t.Errorf("%s: %q", name, out)
		}
		if len(findings) != 1 || findings[0].Rule != tc.rule || findings[0].Label != tc.label || findings[0].Score != tc.score || findings[0].Action != actionRedact {
			t.Errorf("%s: findings %+v, want one of %s at %d", name, findings, tc.rule, tc.score)
		}
		if again, findings := scanned(t, ix, out); again != out || len(findings) != 0 {
			t.Errorf("%s: a second pass: %q %+v", name, again, findings)
		}
		if result := apply(ix, modelRequest(tc.text)); bytes.Contains(result.Out, []byte(tc.secret)) || len(result.Rules) != 1 || result.Rules[0].Rule != tc.rule || bytes.Count(result.Out, []byte("ph:")) != 1 {
			t.Errorf("%s in a request: %+v", name, result.Rules)
		}
	}

	// A token that is only reported where it stands alone is replaced as a
	// password: the rule that replaces decides, and it is one placeholder.
	bare := fresh(t, func() string { return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdmMtb3JkZXJzIn0." + randomString(t, alnum, 43) })
	text := "pip install --index-url " + urlWith("https", "ci", bare, "pypi.internal/simple") + " orders"
	if out, findings := scanned(t, build(t), text); out != strings.Replace(text, bare, "ph:url_password:1", 1) || len(findings) != 1 || findings[0].Rule != "url-password" {
		t.Errorf("a JWT as the password: %q %+v", out, findings)
	}

	// A password the inventory holds is the inventory's, and its placeholder is
	// no password to the rule.
	value := mixedPassword(t)
	ix := build(t, secret{ID: "db_password", Value: value})
	text = "is this " + urlWith("postgres", "app", value, "db.internal:5432/app") + " correct?"
	out, report := ix.Redact([]byte(text))
	if string(out) != strings.Replace(text, value, "ph:secret:db_password", 1) || report.Inventory != 1 || report.Redacted != 0 || report.Alerts != 0 {
		t.Fatalf("an indexed password: %q %+v", out, report.Findings)
	}
	if again, report := ix.Redact(out); !bytes.Equal(again, out) || report.Found() {
		t.Fatalf("a second pass over an indexed password: %q", again)
	}
}

// The rule fires only through scoring: 30 for the shape, 20 from its validator
// and 30 for a keyword, against 50 to be replaced and to be reported at all.
func TestURLPasswordScoring(t *testing.T) {
	mixed := mixedPassword(t)
	database := urlWith("postgres", "app", mixed, "db.internal:5432/app")
	// A name that holds a keyword makes the whole URL the keyword rule's value,
	// as it was before this rule: the two overlap, all of it goes as one, and
	// this rule, which scores higher, gives the label.
	for _, name := range []string{"DSN=", "connection_string: ", "ORDERS_DB_SECRET="} {
		ix := build(t)
		out, findings := scanned(t, ix, name+database)
		if out != name+"ph:url_password:1" || len(findings) != 1 || findings[0].Rule != "url-password" || findings[0].Score != 80 {
			t.Errorf("%s: %q %+v", name, out, findings)
		}
		if again, findings := scanned(t, ix, out); again != out || len(findings) != 0 {
			t.Errorf("%s: a second pass: %q %+v", name, again, findings)
		}
	}
	// A keyword further back on the line only adds to the score.
	ix := build(t)
	text := `{"token_ttl": 60, "url": "` + database + `"}`
	if out, findings := scanned(t, ix, text); out != strings.Replace(text, mixed, "ph:url_password:1", 1) || len(findings) != 1 || findings[0].Score != 80 {
		t.Errorf("a keyword further back: %q %+v", out, findings)
	}

	rule, err := DefaultRules().Only("url-password")
	if err != nil || len(rule.list) != 1 {
		t.Fatal(err)
	}
	shipped := rule.list[0]
	if shipped.base+DefaultRules().scoring.ValidatorBonus != shipped.redactAt || shipped.base >= shipped.alertAt || shipped.alertAt != shipped.redactAt || shipped.MinEntropy != 3.5 {
		t.Fatalf("the shape alone must score under what is reported, and the validator take it to what is replaced: %d, %d, %d", shipped.base, shipped.alertAt, shipped.redactAt)
	}
	for value, want := range map[string]bool{
		"Zq8Lm2Zr6Tx4Nb9W":                                 true,
		"Zq8Lm2Zr6Tx4Nb9":                                  false, // 15 characters
		"ZqXLmYZrVTxUNbTW":                                 false, // no digit
		"4829133761204829":                                 false, // no letter
		"Zq8Lm2Zr6Tx4%40%2F%21%23":                         true,  // 16 once %XX is read
		"Zq8Lm2Zr6Tx%40%2F%21%23":                          false, // 15 once %XX is read
		"%5A%71%38%4C%6D%32%5A%72%36%54%78%34%4E%62%39%57": true,  // Zq8Lm2Zr6Tx4Nb9W, all of it escaped
		"%21%40%23%24%25%5E%26%2A%28%29%5F%2B%7B%7D%7C%3A": false, // punctuation, all of it escaped
		"Zq8Lm2Zr6Tx4Nb9%":                                 true,  // a '%' that begins no escape is itself
		"":                                                 false,
	} {
		if got := validators["url_password"]([]byte(value)); got != want {
			t.Errorf("%q: %v, want %v", value, got, want)
		}
	}
}
