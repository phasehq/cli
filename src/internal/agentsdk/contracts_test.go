package agentsdk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalFixturesRoundTrip(t *testing.T) {
	t.Run("capabilities response", func(t *testing.T) {
		value := fixtureRoundTrip[CapabilitiesResponse](t, "capabilities_response.json")
		if err := value.Validate(); err != nil {
			t.Fatalf("canonical capabilities rejected: %v", err)
		}
		if len(value.Services) != 2 || value.Services[1].ClientMatchers[1].Kind != ClientMatcherURIScheme {
			t.Fatalf("capabilities response did not decode: %+v", value)
		}
	})
	t.Run("error response", func(t *testing.T) {
		fixtureRoundTrip[ErrorResponse](t, "error_response.json")
	})
}

func TestSensitiveMaterialIsRedactedFromFmt(t *testing.T) {
	auth := AgentAuthentication("durable-token-sentinel")
	for _, formatted := range []string{fmt.Sprintf("%v", auth), fmt.Sprintf("%+v", auth), fmt.Sprintf("%#v", auth)} {
		if strings.Contains(formatted, "token-sentinel") {
			t.Fatalf("fmt leaked a token: %s", formatted)
		}
	}
}

func TestAgentRequestCooldownContractFixture(t *testing.T) {
	request := readContractFixture[AgentRequest](t, "agent_request.json")
	if !request.Cooldown || request.Kind != RequestCredentialUpdate || request.CredentialProvider != "aws" || request.Markdown != "Update AWS permissions" || request.Status != RequestPending {
		t.Fatalf("request contract fields = %+v", request)
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("Marshal request: %v", err)
	}
	if !bytes.Contains(encoded, []byte(`"cooldown":true`)) {
		t.Fatalf("cooldown missing from request wire JSON: %s", encoded)
	}
}

func fixtureRoundTrip[T any](t *testing.T, name string) T {
	t.Helper()
	raw := readFixture(t, name)
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("Unmarshal %s: %v", name, err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal %s: %v", name, err)
	}
	assertJSONEqual(t, raw, encoded)
	return value
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "contracts", "v1", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func assertJSONEqual(t *testing.T, want, got []byte) {
	t.Helper()
	var wantValue interface{}
	var gotValue interface{}
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatalf("decode expected JSON: %v", err)
	}
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("decode actual JSON: %v", err)
	}
	if !reflect.DeepEqual(wantValue, gotValue) {
		t.Fatalf("JSON mismatch\nwant: %s\n got: %s", want, got)
	}
}

func readContractFixture[T any](t *testing.T, name string) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(readFixture(t, name), &value); err != nil {
		t.Fatalf("unmarshal contract fixture %s: %v", name, err)
	}
	return value
}
