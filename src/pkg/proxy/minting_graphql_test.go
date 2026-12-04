package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/agentapi"
)

func railwayConnection() agentapi.Connection {
	return withProviderRules(nil, agentapi.Connection{ServiceType: "railway", Protocol: "http"})
}

func gitlabConnection() agentapi.Connection {
	return withProviderRules(nil, agentapi.Connection{ServiceType: "gitlab", Protocol: "http"})
}

func graphQLPost(t *testing.T, target, contentType, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	return request
}

const railwayAPI = "https://backboard.railway.example/graphql/v2"

// Every way a request can carry a document that names a guarded field is
// refused, whatever the field is called there and whichever reading of the
// body a server takes.
func TestGraphQLGuardRefusesAGuardedFieldHoweverItIsSent(t *testing.T) {
	connection := railwayConnection()
	query := url.QueryEscape("mutation { apiTokenCreate(input: {name: \"x\"}) }")
	for name, request := range map[string]*http.Request{
		"a mutation in a JSON body":               graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { apiTokenCreate(input: {name: \"x\"}) }"}`),
		"the name spelled in JSON escapes":        graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { apiTokenCreate(input: {name: \"x\"}) }"}`),
		"under an alias":                          graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { harmless: apiTokenCreate(input: {name: \"x\"}) }"}`),
		"in a fragment":                           graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { ...f } fragment f on Mutation { apiTokenCreate(input: {name: \"x\"}) }"}`),
		"with no space around it":                 graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation{apiTokenCreate(input:{name:\"x\"})}"}`),
		"in the second of a batch":                graphQLPost(t, railwayAPI, "application/json", `[{"query":"{ me { id } }"},{"query":"mutation { projectTokenCreate(input: {}) }"}]`),
		"in the first of two query members":       graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }","query":"{ me { id } }"}`),
		"in the second of two query members":      graphQLPost(t, railwayAPI, "application/json", `{"query":"{ me { id } }","query":"mutation { apiTokenCreate(input: {}) }"}`),
		"a JSON body with no content type":        graphQLPost(t, railwayAPI, "", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
		"a JSON body called text":                 graphQLPost(t, railwayAPI, "text/plain", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
		"a form body":                             graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "query="+query),
		"a form body with the name percent-coded": graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "query=mutation+%7B+%61piTokenCreate+%7D"),
		"a form body split at a semicolon":        graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "a=b;query="+query),
		"the document as the body":                graphQLPost(t, railwayAPI, "application/graphql", "mutation { apiTokenCreate(input: {}) }"),
		"the query string of a POST":              graphQLPost(t, railwayAPI+"?query="+query, "application/json", `{}`),
		"JSON escapes under a form content type":  graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
		"a form inside a JSON string":             graphQLPost(t, railwayAPI, "application/json", `{"x":"&query=mutation%7B%61piTokenCreate%7D&y="}`),
		"JSON escapes under the document type":    graphQLPost(t, railwayAPI, "application/graphql", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
		"another version of the path":             graphQLPost(t, "https://backboard.railway.example/graphql/internal", "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
		"the path in another case with a slash":   graphQLPost(t, "https://backboard.railway.example/GraphQL/v2/", "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }"}`),
	} {
		blocked, err := CredentialMintingBlocked(request, connection)
		if err != nil || blocked == nil || !strings.HasPrefix(blocked.Operation, "Railway ") {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	get, err := http.NewRequest(http.MethodGet, railwayAPI+"?query="+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	if blocked, err := CredentialMintingBlocked(get, connection); err != nil || blocked == nil || blocked.Operation != "Railway API token" {
		t.Fatalf("a GET with the document in its query string: blocked=%#v err=%v", blocked, err)
	}
}

// An ordinary call passes, with its body still there to forward, and a name
// that only holds a guarded one is not that field.
func TestGraphQLGuardLeavesOrdinaryCallsAlone(t *testing.T) {
	connection := railwayConnection()
	for name, body := range map[string]string{
		"a query":                     `{"query":"query { me { id name } }","variables":{"id":"123"}}`,
		"a mutation that is not held": `{"query":"mutation { serviceCreate(input: {name: \"api\"}) { id } }"}`,
		"a longer name":               `{"query":"mutation { apiTokenCreateRequest_v2 { id } }"}`,
		"a name that ends with it":    `{"query":"{ myapiTokenCreate }"}`,
		"a batch":                     `[{"query":"{ me { id } }"},{"query":"{ projects { edges { node { id } } } }"}]`,
		"nothing to run":              `{}`,
	} {
		request := graphQLPost(t, railwayAPI, "application/json", body)
		if blocked, err := CredentialMintingBlocked(request, connection); err != nil || blocked != nil {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
			continue
		}
		assertRequestBody(t, request, body)
	}
	form := graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "query=%7B+me+%7B+id+%7D+%7D")
	if blocked, err := CredentialMintingBlocked(form, connection); err != nil || blocked != nil {
		t.Fatalf("a form query: blocked=%#v err=%v", blocked, err)
	}
	// The same document to a path no rule names is not read at all.
	elsewhere := graphQLPost(t, "https://backboard.railway.example/api/other", "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }"}`)
	if blocked, err := CredentialMintingBlocked(elsewhere, connection); err != nil || blocked != nil {
		t.Fatalf("a path no rule names: blocked=%#v err=%v", blocked, err)
	}
	unread := graphQLPost(t, "https://backboard.railway.example/api/other", "application/json", `not json`)
	unread.Header.Set("Content-Encoding", "gzip")
	if blocked, err := CredentialMintingBlocked(unread, connection); err != nil || blocked != nil {
		t.Fatalf("an unreadable body to a path no rule names: blocked=%#v err=%v", blocked, err)
	}
}

// What the proxy cannot read on a guarded path is refused, and the refusal
// says what to send instead.
func TestGraphQLGuardRefusesWhatItCannotRead(t *testing.T) {
	connection := railwayConnection()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(`{"query":"mutation { apiTokenCreate(input: {}) }"}`))
	_ = writer.Close()
	gzipped := graphQLPost(t, railwayAPI, "application/json", compressed.String())
	gzipped.Header.Set("Content-Encoding", "gzip")

	long := graphQLPost(t, railwayAPI, "application/json", `{"query":"{ me { id } }","variables":{"file":"`+strings.Repeat("a", GraphQLInspectionLimit)+`"}}`)
	unsized := graphQLPost(t, railwayAPI, "application/json", "")
	unsized.Body = io.NopCloser(strings.NewReader(`{"variables":{"file":"` + strings.Repeat("a", GraphQLInspectionLimit) + `"}}`))
	unsized.ContentLength = -1

	stored := url.QueryEscape(`{"persistedQuery":{"version":1,"sha256Hash":"abc"}}`)
	storedGet, err := http.NewRequest(http.MethodGet, railwayAPI+"?extensions="+stored, nil)
	if err != nil {
		t.Fatal(err)
	}
	brokenQuery, err := http.NewRequest(http.MethodGet, railwayAPI, nil)
	if err != nil {
		t.Fatal(err)
	}
	brokenQuery.URL.RawQuery = "query=%zz"

	twoContentTypes := graphQLPost(t, railwayAPI, "application/json", `{"query":"{ me { id } }"}`)
	twoContentTypes.Header.Add("Content-Type", "application/graphql; charset=utf-16le")

	for name, tc := range map[string]struct {
		request *http.Request
		reason  string
	}{
		"a compressed body":                {gzipped, "compressed"},
		"a multipart body":                 {graphQLPost(t, railwayAPI, "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{}\r\n--x--\r\n"), "multipart"},
		"a body over the bound":            {long, "too large"},
		"a body over the bound, unsized":   {unsized, "too large"},
		"a body that is not JSON":          {graphQLPost(t, railwayAPI, "application/json", `{'query': 'mutation { x }'}`), "not JSON"},
		"two JSON values":                  {graphQLPost(t, railwayAPI, "application/json", `{"query":"{ me { id } }"} {"query":"{ me { id } }"}`), "not JSON"},
		"JSON in another charset":          {graphQLPost(t, railwayAPI, "application/json; charset=utf-16le", "{\x00}\x00"), "UTF-8"},
		"a document in another charset":    {graphQLPost(t, railwayAPI, "application/graphql; charset=utf-16le", "{\x00}\x00"), "UTF-8"},
		"a Content-Type that cannot be":    {graphQLPost(t, railwayAPI, "application/graphql; charset=utf-16le; @", "{\x00}\x00"), "Content-Type"},
		"a Content-Type with no type":      {graphQLPost(t, railwayAPI, "; charset=utf-16le", "{\x00}\x00"), "Content-Type"},
		"two Content-Types":                {twoContentTypes, "Content-Type"},
		"a form that cannot be decoded":    {graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "query=%zz"), "form"},
		"a query string that cannot be":    {brokenQuery, "query string"},
		"a stored query by its hash":       {graphQLPost(t, railwayAPI, "application/json", `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`), "stored query"},
		"a stored query, name in escapes":  {graphQLPost(t, railwayAPI, "application/json", `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`), "stored query"},
		"a stored query in a GET":          {storedGet, "stored query"},
		"a stored query in a form's value": {graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", "extensions="+stored), "stored query"},
	} {
		blocked, err := CredentialMintingBlocked(tc.request, connection)
		var unread *MintingInspectionError
		if blocked != nil || !errors.Is(err, ErrMintingInspectionUnavailable) || !errors.As(err, &unread) || !strings.Contains(unread.Reason, tc.reason) {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	// A guarded field is named before the request is called unreadable for a
	// stored query, so the answer names the credential.
	both := graphQLPost(t, railwayAPI, "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`)
	if blocked, err := CredentialMintingBlocked(both, connection); err != nil || blocked == nil {
		t.Fatalf("a guarded field with a stored query: blocked=%#v err=%v", blocked, err)
	}
}

// A client that streams its body sends no length, and the body may hold
// nothing: the request is then its query string alone, and is judged by it.
func TestGraphQLGuardReadsARequestWhoseStreamedBodyIsEmpty(t *testing.T) {
	connection := railwayConnection()
	streamed := func(method, query, contentType string) *http.Request {
		t.Helper()
		request, err := http.NewRequest(method, railwayAPI+"?query="+url.QueryEscape(query), io.NopCloser(strings.NewReader("")))
		if err != nil {
			t.Fatal(err)
		}
		request.ContentLength = -1
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}
		return request
	}
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		for _, contentType := range []string{"", "application/json", "application/graphql", "application/x-www-form-urlencoded", "text/plain;charset=UTF-8"} {
			ordinary := streamed(method, "{ me { id } }", contentType)
			if blocked, err := CredentialMintingBlocked(ordinary, connection); blocked != nil || err != nil {
				t.Errorf("%s with Content-Type %q and an empty streamed body: blocked=%#v err=%v", method, contentType, blocked, err)
			}
			if rest, err := io.ReadAll(ordinary.Body); err != nil || len(rest) != 0 {
				t.Errorf("%s with Content-Type %q: body after the check = %q, %v", method, contentType, rest, err)
			}
			guarded := streamed(method, "mutation { apiTokenCreate(input: {}) }", contentType)
			if blocked, err := CredentialMintingBlocked(guarded, connection); blocked == nil || err != nil {
				t.Errorf("%s naming a guarded field with an empty streamed body: blocked=%#v err=%v", method, blocked, err)
			}
		}
	}
}

// A body is also read as a form, whatever it says it is. Only a piece that
// could hold a JSON string is handed to a JSON reader, so a large body of many
// short pieces costs a few allocations a piece, and a JSON value in a form is
// still read.
func TestGraphQLGuardReadsAFormValueAsJSONOnlyWhenItCouldHoldAString(t *testing.T) {
	for text, want := range map[string]bool{
		`{"a":"b"}`: true, ` [1]`: true, "\t\r\n\"text\"": true, `"`: true,
		"": false, " ": false, "a": false, "1": false, "-1": false, "true": false, "null": false, "query": false, "\ufeff{}": false,
	} {
		if got := mayHoldJSONString(text); got != want {
			t.Errorf("mayHoldJSONString(%q) = %v, want %v", text, got, want)
		}
	}
	const pieces = 20000
	body := strings.Repeat("a&", pieces)
	allocations := testing.AllocsPerRun(5, func() {
		if texts, complete := appendFormTexts(nil, body); !complete || len(texts) != 2*pieces {
			t.Fatalf("texts read = %d, complete = %v, want %d", len(texts), complete, 2*pieces)
		}
	})
	if perPiece := allocations / pieces; perPiece > 2 {
		t.Fatalf("a body of short pieces costs %.1f allocations a piece", perPiece)
	}
	connection := railwayConnection()
	for name, body := range map[string]string{
		"an object":                 "extensions=" + url.QueryEscape(`{"note":"apiTokenCreate"}`),
		"an array":                  "variables=" + url.QueryEscape(` ["apiTokenCreate"]`),
		"a string with escapes":     "query=" + url.QueryEscape(`"mutation { \u0061piTokenCreate(input: {}) }"`),
		"an object after a newline": "extensions=" + url.QueryEscape("\n{\"query\":\"mutation { apiTokenCreate }\"}"),
	} {
		request := graphQLPost(t, railwayAPI, "application/x-www-form-urlencoded", body)
		if blocked, err := CredentialMintingBlocked(request, connection); blocked == nil || err != nil {
			t.Errorf("a form value that is %s: blocked=%#v err=%v", name, blocked, err)
		}
	}
}

// GitLab's rules cover its API under a relative URL root, the ".json" spelling
// Rails also routes, and every field that hands back a new token.
func TestGraphQLGuardCoversGitLabsFieldsAndPaths(t *testing.T) {
	connection := gitlabConnection()
	for field, operation := range map[string]string{
		"personalAccessTokenCreate":     "GitLab personal access token",
		"personalAccessTokenRotate":     "GitLab personal access token rotation",
		"clusterAgentTokenCreate":       "GitLab cluster agent token",
		"pipelineTriggerCreate":         "GitLab pipeline trigger token",
		"runnerCreate":                  "GitLab runner authentication token",
		"ephemeralAuthenticationToken":  "GitLab runner authentication token",
		"runnersRegistrationTokenReset": "GitLab runner registration token reset",
	} {
		for _, target := range []string{
			"https://gitlab.example/api/graphql",
			"https://gitlab.example/api/graphql.json",
			"https://gitlab.example/API/GraphQL/",
			"https://gitlab.example/gitlab/api/graphql",
			"https://gitlab.example//api/./graphql",
		} {
			request := graphQLPost(t, target, "application/json", `{"query":"mutation { `+field+`(input: {}) { errors } }"}`)
			blocked, err := CredentialMintingBlocked(request, connection)
			if err != nil || blocked == nil || blocked.Operation != operation {
				t.Errorf("%s at %s: blocked=%#v err=%v", field, target, blocked, err)
			}
		}
	}
	// A runner's token read back off any query is the same field.
	read := graphQLPost(t, "https://gitlab.example/api/graphql", "application/json", `{"query":"{ runner(id: \"gid://gitlab/Ci::Runner/1\") { ephemeralAuthenticationToken } }"}`)
	mustBeGuarded(t, read, connection)
	ordinary := graphQLPost(t, "https://gitlab.example/api/graphql", "application/json", `{"query":"{ currentUser { username } project(fullPath: \"a/b\") { name } }"}`)
	if blocked, err := CredentialMintingBlocked(ordinary, connection); err != nil || blocked != nil {
		t.Fatalf("an ordinary GitLab query: blocked=%#v err=%v", blocked, err)
	}
	// The REST rules of the same guard still apply beside the GraphQL ones.
	rest, _ := http.NewRequest(http.MethodPost, "https://gitlab.example/api/v4/projects/42/access_tokens", nil)
	mustBeGuarded(t, rest, connection)
}

// One message of a WebSocket opened on a guarded path is read like a body:
// its strings, and the JSON a string of it holds.
func TestGraphQLMessageBlockedReadsAWebSocketMessage(t *testing.T) {
	gitlab := gitlabConnection()
	cable, _ := url.Parse("https://gitlab.example/-/cable")
	fields := GraphQLGuardFields(gitlab, cable)
	if len(fields) == 0 {
		t.Fatal("GitLab's cable path is not guarded")
	}
	relative, _ := url.Parse("https://gitlab.example/gitlab/-/cable")
	if len(GraphQLGuardFields(gitlab, relative)) == 0 {
		t.Fatal("GitLab's cable path under a relative URL root is not guarded")
	}
	other, _ := url.Parse("https://gitlab.example/api/v4/projects")
	if GraphQLGuardFields(gitlab, other) != nil || GraphQLGuardFields(agentapi.Connection{}, cable) != nil {
		t.Fatal("a path no rule names has guarded fields")
	}
	railway, _ := url.Parse(railwayAPI)
	railwayFields := GraphQLGuardFields(railwayConnection(), railway)

	for name, tc := range map[string]struct {
		message string
		fields  []agentapi.SecretGuardGraphQLField
	}{
		"a graphql-transport-ws subscribe":      {`{"id":"1","type":"subscribe","payload":{"query":"mutation { apiTokenCreate(input: {}) }"}}`, railwayFields},
		"the name in JSON escapes":              {`{"id":"1","type":"subscribe","payload":{"query":"mutation { apiTokenCreate(input: {}) }"}}`, railwayFields},
		"an ActionCable subscribe":              {`{"command":"subscribe","identifier":"{\"channel\":\"GraphqlChannel\",\"query\":\"mutation { personalAccessTokenCreate(input: {}) { token } }\"}"}`, fields},
		"an ActionCable identifier in escapes":  {`{"command":"subscribe","identifier":"{\"channel\":\"GraphqlChannel\",\"query\":\"mutation { personalAccessTokenCr\\u0065ate(input: {}) { token } }\"}"}`, fields},
		"an identifier nested once more":        {`{"command":"message","identifier":"{}","data":"{\"params\":\"{\\\"query\\\":\\\"mutation { runnerCr\\\\u0065ate }\\\"}\"}"}`, fields},
		"an identifier with space before it":    {`{"command":"subscribe","identifier":"  \n{\"query\":\"mutation { pipelineTriggerCr\\u0065ate }\"}"}`, fields},
		"an identifier that is an array":        {`{"identifier":"[{\"query\":\"mutation { pipelineTriggerCr\\u0065ate }\"}]"}`, fields},
		"an ActionCable identifier, whole name": {`{"command":"subscribe","identifier":"{\"query\":\"{ runner(id: 1) { ephemeralAuthenticationToken } }\"}"}`, fields},
	} {
		blocked, err := GraphQLMessageBlocked([]byte(tc.message), tc.fields)
		if err != nil || blocked == nil {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	for name, message := range map[string]string{
		"connection_init":       `{"type":"connection_init","payload":{}}`,
		"a ping":                `{"type":"ping"}`,
		"a subscription":        `{"id":"1","type":"subscribe","payload":{"query":"subscription { deploymentLogs(deploymentId: \"d\") { message } }"}}`,
		"an ActionCable query":  `{"command":"subscribe","identifier":"{\"channel\":\"GraphqlChannel\",\"query\":\"subscription { issuableAssigneesUpdated(issuableId: 1) { id } }\"}"}`,
		"an empty message":      ``,
		"a message of spaces":   "  \n",
		"a string that is JSON": `"{ me }"`,
	} {
		if blocked, err := GraphQLMessageBlocked([]byte(message), append(fields, railwayFields...)); err != nil || blocked != nil {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	for name, message := range map[string]string{
		"a message that is not JSON": `subscribe mutation { x }`,
		"a stored query":             `{"type":"subscribe","payload":{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}}`,
		"a message over the bound":   `{"a":"` + strings.Repeat("a", GraphQLInspectionLimit) + `"}`,
	} {
		blocked, err := GraphQLMessageBlocked([]byte(message), railwayFields)
		if blocked != nil || !errors.Is(err, ErrMintingInspectionUnavailable) {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	// With no fields there is nothing to read a message for.
	if blocked, err := GraphQLMessageBlocked([]byte("not json"), nil); err != nil || blocked != nil {
		t.Fatalf("no fields: blocked=%#v err=%v", blocked, err)
	}
}

// A text nested in a message is read by the server's own parser, and not
// every one is as strict as this proxy's. Ruby's takes comments and drops the
// backslash of an escape it does not know, and GitLab reads a cable message's
// "identifier" with it, so a name spelled in escapes is found whether or not
// the text around it parses here.
func TestGraphQLGuardReadsANestedTextItCannotParse(t *testing.T) {
	cable, _ := url.Parse("https://gitlab.example/-/cable")
	fields := GraphQLGuardFields(gitlabConnection(), cable)
	for name, message := range map[string]string{
		"a block comment":               `{"command":"subscribe","identifier":"{\"channel\":\"GraphqlChannel\",/**/\"query\":\"mutation { personalAccessTokenCr\\u0065ate(input: {}) { token } }\"}"}`,
		"a line comment":                `{"command":"subscribe","identifier":"{\"channel\":\"GraphqlChannel\", // x\n\"query\":\"mutation { runnerCr\\u0065ate(input: {}) { runner { id } } }\"}"}`,
		"an escape no parser knows":     `{"command":"subscribe","identifier":"{\"query\":\"mutation { pipelineTrigg\\erCreate }\"}"}`,
		"an upper-case escape":          `{"command":"subscribe","identifier":"{/**/\"query\":\"mutation { runnerCr\\U0065ate }\"}"}`,
		"a comment one level further":   `{"command":"message","identifier":"{}","data":"{\"params\":\"{/**/\\\"query\\\":\\\"mutation { runnerCr\\\\u0065ate }\\\"}\"}"}`,
		"a trailing comma":              `{"command":"subscribe","identifier":"{\"query\":\"mutation { clusterAgentTokenCr\\u0065ate }\",}"}`,
		"a text that is not a document": `{"command":"subscribe","identifier":"query=mutation { personalAccessTokenCr\\u0065ate }"}`,
	} {
		blocked, err := GraphQLMessageBlocked([]byte(message), fields)
		if name == "an upper-case escape" {
			// "\U" is no escape: the name is spelled "runnerCrU0065ate".
			if err != nil || blocked != nil {
				t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
			}
			continue
		}
		if err != nil || blocked == nil {
			t.Errorf("%s: blocked=%#v err=%v", name, blocked, err)
		}
	}
	// The same over HTTP, in a variable a server may parse for itself.
	request := graphQLPost(t, "https://gitlab.example/api/graphql", "application/json", `{"query":"{ currentUser { id } }","variables":"{/**/\"q\":\"runnersRegistrationTokenR\\u0065set\"}"}`)
	mustBeGuarded(t, request, gitlabConnection())

	for text, want := range map[string]string{
		`plain`:                 "plain",
		`a\u0065b`:              "aeb",
		`a\u00e9b`:              "aéb",
		`\ud83d\ude00`:          "😀",
		`\ud83dx`:               "\ufffdx",
		`a\qb`:                  "aqb",
		`a\\b`:                  `a\b`,
		`tab\there`:             "tab\there",
		`\"quoted\"`:            `"quoted"`,
		`short \u00`:            "short u00",
		`ends in a backslash \`: `ends in a backslash \`,
	} {
		if got := looseJSONUnescape(text); got != want {
			t.Errorf("looseJSONUnescape(%q) = %q, want %q", text, got, want)
		}
	}
}

// A GraphQL server is often mounted at a path and answers for everything
// under it, so a rule covers its path and whatever follows.
func TestGraphQLGuardCoversEveryPathUnderAGuardedOne(t *testing.T) {
	gitlab, railway := gitlabConnection(), railwayConnection()
	for target, connection := range map[string]agentapi.Connection{
		"https://gitlab.example/-/cable":                       gitlab,
		"https://gitlab.example/-/cable/":                      gitlab,
		"https://gitlab.example/-/cable/x":                     gitlab,
		"https://gitlab.example/-/CABLE/x/y;z":                 gitlab,
		"https://gitlab.example/gitlab/-/cable/x":              gitlab,
		"https://gitlab.example/-/cable%2Fx":                   gitlab,
		"https://gitlab.example/-/./cable//x":                  gitlab,
		"https://gitlab.example/api/graphql/x":                 gitlab,
		"https://gitlab.example/api/graphql.json":              gitlab,
		"https://backboard.railway.example/graphql":            railway,
		"https://backboard.railway.example/graphql/":           railway,
		"https://backboard.railway.example/graphql/v2":         railway,
		"https://backboard.railway.example/graphql/internal":   railway,
		"https://backboard.railway.example/graphql/v2/x":       railway,
		"https://backboard.railway.example/GraphQL;x/v2":       railway,
		"https://backboard.railway.example/x/..;/graphql/v2/x": railway,
	} {
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(GraphQLGuardFields(connection, parsed)) == 0 {
			t.Errorf("%s is not guarded", target)
		}
	}
	for target, connection := range map[string]agentapi.Connection{
		"https://gitlab.example/-/cables":              gitlab,
		"https://gitlab.example/-/cablex/x":            gitlab,
		"https://gitlab.example/a/b/-/cable":           gitlab,
		"https://gitlab.example/api/v4/projects":       gitlab,
		"https://gitlab.example/api/graphqlx":          gitlab,
		"https://backboard.railway.example/graphqlx":   railway,
		"https://backboard.railway.example/v2/graphql": railway,
		"https://backboard.railway.example/":           railway,
	} {
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if fields := GraphQLGuardFields(connection, parsed); len(fields) != 0 {
			t.Errorf("%s is guarded: %v", target, fields)
		}
	}
	under := graphQLPost(t, "https://backboard.railway.example/graphql/v2/anything", "application/json", `{"query":"mutation { apiTokenCreate(input: {}) }"}`)
	mustBeGuarded(t, under, railway)
	for path, want := range map[string]string{"/": "/", "/a": "/a", "/a/": "/a", "/a/b": "/a", "/a/b/c": "/a"} {
		if got := leadingSegments(path, 1); got != want {
			t.Errorf("leadingSegments(%q, 1) = %q, want %q", path, got, want)
		}
	}
	if got := leadingSegments("/a/b/c", 2); got != "/a/b" {
		t.Errorf("leadingSegments(/a/b/c, 2) = %q", got)
	}
}

func TestContainsGraphQLNameMatchesWholeNamesOnly(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"apiTokenCreate", true},
		{"{apiTokenCreate}", true},
		{"a:apiTokenCreate(", true},
		{"x apiTokenCreate\n", true},
		{"apiTokenCreateX apiTokenCreate", true},
		{"apiTokenCreateapiTokenCreate", false},
		{"_apiTokenCreate", false},
		{"apiTokenCreate_", false},
		{"apiTokenCreate2", false},
		{"9apiTokenCreate", false},
		{"apitokencreate", false},
		{"", false},
	} {
		if got := containsGraphQLName(tc.text, "apiTokenCreate"); got != tc.want {
			t.Errorf("containsGraphQLName(%q) = %t, want %t", tc.text, got, tc.want)
		}
	}
}
