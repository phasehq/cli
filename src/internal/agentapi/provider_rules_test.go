package agentapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// decodeProviderRules decodes the rules the service's manifest sends into the
// Connection, as a config payload carries them. (providerrulestest imports
// this package, so its files are read directly here.)
func decodeProviderRules(t *testing.T, connection *Connection) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("providerrulestest", connection.ServiceType+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, connection); err != nil {
		t.Fatal(err)
	}
}

func TestProviderRulesDecodeFromTheConfigPayload(t *testing.T) {
	aws := Connection{ServiceType: "aws"}
	decodeProviderRules(t, &aws)
	if aws.SecretGuard.Unsupported() || len(aws.SecretGuard.Operations["sts"]) == 0 ||
		len(aws.SecretGuard.Paths) == 0 || len(aws.CredentialEnvironment) == 0 {
		t.Fatalf("aws rules = %+v %v", aws.SecretGuard, aws.CredentialEnvironment)
	}
	if err := ValidateCredentialEnvironment(aws.CredentialEnvironment); err != nil {
		t.Fatal(err)
	}
	// What the Agent may be shown is the rules as the Console sent them.
	encoded, err := json.Marshal(aws.SecretGuard)
	if err != nil || !strings.Contains(string(encoded), `"operations"`) {
		t.Fatalf("encoded = %s err=%v", encoded, err)
	}
}

func TestCredentialEnvironmentNamesAreBounded(t *testing.T) {
	for _, names := range [][]string{
		{"lower_case"}, {"WITH,COMMA"}, {"1LEADING_DIGIT"}, {""}, {"A-B"}, {strings.Repeat("A", 129)},
		make([]string, 65),
	} {
		if err := ValidateCredentialEnvironment(names); err == nil {
			t.Errorf("%q was accepted", names)
		}
	}
	if err := ValidateCredentialEnvironment([]string{"GITHUB_TOKEN", "_X1", strings.Repeat("A", 128)}); err != nil {
		t.Fatal(err)
	}
}

// The canonical config fixture carries the AWS rules the manifest sends, and
// its AWS Connection is usable.
func TestCanonicalConfigFixtureCarriesTheAWSProviderRules(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "runtime_config_response.json"))
	if err != nil {
		t.Fatal(err)
	}
	var response RuntimeConfig
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	fixture := response.Connections[0]
	want := Connection{ServiceType: "aws"}
	decodeProviderRules(t, &want)
	if fixture.AccessPolicyFailure() != "" {
		t.Fatalf("the fixture's AWS Connection is unavailable: %s", fixture.AccessPolicyFailure())
	}
	for name, pair := range map[string][2]any{
		"credentialEnvironment": {fixture.CredentialEnvironment, want.CredentialEnvironment},
		"secretGuard":           {fixture.SecretGuard, want.SecretGuard},
	} {
		left, _ := json.Marshal(pair[0])
		right, _ := json.Marshal(pair[1])
		var leftValue, rightValue any
		_ = json.Unmarshal(left, &leftValue)
		_ = json.Unmarshal(right, &rightValue)
		if !reflect.DeepEqual(leftValue, rightValue) {
			t.Errorf("fixture %s differs from providerrulestest/aws.json", name)
		}
	}
}

// A GraphQL API's guard names fields, not paths: it decodes as the Console
// sends it, and is what the Agent is shown.
func TestGraphQLGuardRulesDecodeFromTheConfigPayload(t *testing.T) {
	railway := Connection{ServiceType: "railway"}
	decodeProviderRules(t, &railway)
	want := []SecretGuardGraphQL{{Pattern: "/graphql/*", Fields: []SecretGuardGraphQLField{
		{Name: "apiTokenCreate", Operation: "Railway API token"},
		{Name: "projectTokenCreate", Operation: "Railway project token"},
	}}}
	if railway.SecretGuard.Unsupported() || !reflect.DeepEqual(railway.SecretGuard.GraphQL, want) ||
		len(railway.SecretGuard.Paths) != 0 || len(railway.SecretGuard.Operations) != 0 || railway.AccessPolicyFailure() != "" {
		t.Fatalf("railway guard = %+v", railway.SecretGuard)
	}
	encoded, err := json.Marshal(railway.SecretGuard)
	if err != nil || !strings.Contains(string(encoded), `"graphql"`) || !strings.Contains(string(encoded), `"apiTokenCreate"`) {
		t.Fatalf("encoded = %s err=%v", encoded, err)
	}

	gitlab := Connection{ServiceType: "gitlab"}
	decodeProviderRules(t, &gitlab)
	if gitlab.SecretGuard.Unsupported() || len(gitlab.SecretGuard.Paths) == 0 || len(gitlab.SecretGuard.GraphQL) != 4 {
		t.Fatalf("gitlab guard = %+v", gitlab.SecretGuard)
	}
	for _, rule := range gitlab.SecretGuard.GraphQL {
		if len(rule.Fields) != 7 {
			t.Fatalf("gitlab rule %s names %d fields", rule.Pattern, len(rule.Fields))
		}
	}
}

// A guard this client cannot read in full makes the Connection unavailable:
// a rule it dropped would be a call it let through.
func TestAGuardThatCannotBeReadInFullIsUnsupported(t *testing.T) {
	field := `{"name":"tokenCreate","operation":"A token"}`
	for name, guard := range map[string]string{
		"no fields":                       `{"graphql":[{"pattern":"/graphql","fields":[]}]}`,
		"fields left out":                 `{"graphql":[{"pattern":"/graphql"}]}`,
		"a pattern that is not a path":    `{"graphql":[{"pattern":"graphql","fields":[` + field + `]}]}`,
		"a pattern that cannot be read":   `{"graphql":[{"pattern":"/graphql/[","fields":[` + field + `]}]}`,
		"a path pattern that cannot be":   `{"paths":[{"method":"POST","pattern":"/tokens/[a-","operation":"A token"}]}`,
		"a field with no operation":       `{"graphql":[{"pattern":"/graphql","fields":[{"name":"tokenCreate"}]}]}`,
		"a field with a blank operation":  `{"graphql":[{"pattern":"/graphql","fields":[{"name":"tokenCreate","operation":" "}]}]}`,
		"a field with no name":            `{"graphql":[{"pattern":"/graphql","fields":[{"name":"","operation":"A token"}]}]}`,
		"a name that is two words":        `{"graphql":[{"pattern":"/graphql","fields":[{"name":"token Create","operation":"A token"}]}]}`,
		"a name that starts with a digit": `{"graphql":[{"pattern":"/graphql","fields":[{"name":"1token","operation":"A token"}]}]}`,
		"a name with a dot":               `{"graphql":[{"pattern":"/graphql","fields":[{"name":"Mutation.tokenCreate","operation":"A token"}]}]}`,
		"a field member it does not know": `{"graphql":[{"pattern":"/graphql","fields":[{"name":"tokenCreate","operation":"A token","arguments":["x"]}]}]}`,
		"a rule member it does not know":  `{"graphql":[{"pattern":"/graphql","transport":"websocket","fields":[` + field + `]}]}`,
		"a kind of rule it does not know": `{"graphql":[{"pattern":"/graphql","fields":[` + field + `]}],"grpc":[{"method":"/a.B/C"}]}`,
		"graphql that is not a list":      `{"graphql":{"pattern":"/graphql","fields":[` + field + `]}}`,
		"no rules of any kind":            `{"graphql":[]}`,
	} {
		var connection Connection
		if err := json.Unmarshal([]byte(`{"serviceType":"example","secretGuard":`+guard+`}`), &connection); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !connection.SecretGuard.Unsupported() || connection.AccessPolicyFailure() != SecretGuardUnsupported {
			t.Errorf("%s: the guard was read as usable: %+v", name, connection.SecretGuard)
		}
	}
	var connection Connection
	if err := json.Unmarshal([]byte(`{"serviceType":"example","secretGuard":{"graphql":[{"pattern":"/graphql/*","fields":[`+field+`,{"name":"_t0ken","operation":"Another"}]}]}}`), &connection); err != nil {
		t.Fatal(err)
	}
	if connection.SecretGuard.Unsupported() || len(connection.SecretGuard.GraphQL[0].Fields) != 2 {
		t.Fatalf("a well-formed guard was refused: %+v", connection.SecretGuard)
	}
}

func TestGraphQLNames(t *testing.T) {
	for value, want := range map[string]bool{
		"a": true, "_": true, "tokenCreate": true, "_token_2": true, "A9": true,
		"": false, "9a": false, "a-b": false, "a b": false, "a.b": false, "é": false, "a{": false,
	} {
		if GraphQLName(value) != want {
			t.Errorf("GraphQLName(%q) = %t, want %t", value, !want, want)
		}
	}
}
