package agentsdk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Each new action type is forwarded untouched under its own request kind;
// only the few members the contract checks locally are looked at.
func TestAccessAndContextActionsHaveLocalChecksAndStayOpaqueOtherwise(t *testing.T) {
	accepted := map[string]struct {
		kind   RequestKind
		action string
	}{
		"allow by match":             {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"match":{"methods":["DELETE"],"path":"/repos/acme/x"}},"blockedCall":{"method":"DELETE","host":"api.github.com","path":"/repos/acme/x","class":"delete"}}`},
		"allow an AWS call by match": {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"match":{"methods":["POST"],"path":"/"}},"blockedCall":{"method":"POST","host":"ec2.eu-central-1.amazonaws.com","path":"/","class":"create"}}`},
		"allow by class":             {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"delete"}}`},
		"allow with later members":   {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"delete"},"blockedCall":{"anything":["at","all"]},"reviewers":["ops"]}`},
		"renew":                      {RequestAccessChange, `{"type":"agent_grant.renew","version":1,"connectionId":"connection-1"}`},
		"context update":             {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":"# Deploys\n\nUse the staging account first."}`},
		"empty context":              {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":""}`},
		"context at the size cap":    {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":"` + strings.Repeat("é", MaxWorkflowContextLength) + `"}`},
		"create from a preset":       {RequestSetup, `{"type":"agent_connection.create","version":1,"serviceType":"http","name":"GitHub","preset":"github"}`},
		"preset with hosts":          {RequestSetup, `{"type":"agent_connection.create","version":1,"serviceType":"http","name":"GitLab","preset":"gitlab","hosts":[{"match":"exact","value":"gitlab.example.com","port":443}]}`},
	}
	for name, test := range accepted {
		if err := ValidateRequestAction(test.kind, json.RawMessage(test.action)); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	refused := map[string]struct {
		kind   RequestKind
		action string
	}{
		"allow naming the secret guard's class": {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"credential_minting"}}`},
		"allow with class and match":            {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"delete","match":{"methods":["DELETE"]}}}`},
		"allow by AWS action alone":             {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"operation":"ec2:TerminateInstances"}}`},
		"allow with class and classes":          {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"delete","classes":["create"]}}`},
		"allow with neither":                    {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{}}`},
		"allow missing":                         {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1"}`},
		"allow is text":                         {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":"delete"}`},
		"allow class is not text":               {RequestAccessChange, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":7}}`},
		"allow under setup":                     {RequestSetup, `{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"delete"}}`},
		"renew under connection_update":         {RequestConnectionUpdate, `{"type":"agent_grant.renew","version":1,"connectionId":"connection-1"}`},
		"renew carrying a value":                {RequestAccessChange, `{"type":"agent_grant.renew","version":1,"connectionId":"connection-1","value":"sk-live"}`},
		"context without markdown":              {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1}`},
		"context markdown is null":              {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":null}`},
		"context markdown is a list":            {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":["# Deploys"]}`},
		"context over the size cap":             {RequestContextUpdate, `{"type":"agent_workflow.context_update","version":1,"markdown":"` + strings.Repeat("a", MaxWorkflowContextLength+1) + `"}`},
		"context under access_change":           {RequestAccessChange, `{"type":"agent_workflow.context_update","version":1,"markdown":"# Deploys"}`},
		"preset and definition":                 {RequestSetup, `{"type":"agent_connection.create","version":1,"preset":"github","definition":{"specVersion":1}}`},
		"preset is not text":                    {RequestSetup, `{"type":"agent_connection.create","version":1,"preset":{"id":"github"}}`},
		"empty preset":                          {RequestSetup, `{"type":"agent_connection.create","version":1,"preset":""}`},
		"preset is not an ID":                   {RequestSetup, `{"type":"agent_connection.create","version":1,"preset":"git hub/../x"}`},
	}
	for name, test := range refused {
		err := ValidateRequestAction(test.kind, json.RawMessage(test.action))
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), "sk-live") || strings.Contains(err.Error(), "propos") {
			t.Errorf("%s: unsuitable error text: %v", name, err)
		}
	}
}

func TestRequestedDurationIsValidOnlyOnRequestsThatEndInAccess(t *testing.T) {
	seconds := func(value int) *int { return &value }
	for kind, valid := range map[RequestKind]bool{
		RequestSetup: true, RequestAccessChange: true,
		RequestCredentialUpdate: false, RequestConnectionUpdate: false, RequestConnectionRemoval: false, RequestContextUpdate: false,
	} {
		if !ValidRequestDuration(kind, nil) {
			t.Errorf("%s without a duration was refused", kind)
		}
		if got := ValidRequestDuration(kind, seconds(3600)); got != valid {
			t.Errorf("%s with a duration: valid = %t", kind, got)
		}
		if RequestKindEndsInAccess(kind) != valid {
			t.Errorf("%s: ends in access = %t", kind, !valid)
		}
	}
	for _, value := range []int{0, -1, -3600} {
		if ValidRequestDuration(RequestAccessChange, seconds(value)) {
			t.Errorf("a duration of %d seconds was accepted", value)
		}
	}
	// The bounds are the organisation's: the Console states them when it
	// refuses a duration, so the client forwards any positive one.
	for _, value := range []int{1, 299, 300, 86400, 2592000, 2592001} {
		if !ValidRequestDuration(RequestSetup, seconds(value)) {
			t.Errorf("a duration of %d seconds was refused before the Console saw it", value)
		}
	}
}

func TestCreateRequestForwardsEachAccessActionAndItsDuration(t *testing.T) {
	var forwarded map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = nil
		if err := json.NewDecoder(r.Body).Decode(&forwarded); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "id": "request-1", "status": "pending", "kind": forwarded["kind"], "action": forwarded["action"]})
	}))
	defer server.Close()
	client := newTestClient(t, server.URL, AgentAuthentication("durable-token"))
	hour := 3600
	tests := map[string]CreateRequestInput{
		"allow":           {Kind: RequestAccessChange, Title: "Allow DELETE /repos/acme/x on GitHub", DurationSeconds: &hour, Action: json.RawMessage(`{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"match":{"methods":["DELETE"],"path":"/repos/acme/x"}},"blockedCall":{"method":"DELETE","host":"api.github.com","path":"/repos/acme/x","class":"delete"}}`)},
		"renew":           {Kind: RequestAccessChange, Action: json.RawMessage(`{"type":"agent_grant.renew","version":1,"connectionId":"connection-1"}`)},
		"context update":  {Kind: RequestContextUpdate, Action: json.RawMessage(`{"type":"agent_workflow.context_update","version":1,"markdown":"# Deploys"}`)},
		"preset":          {Kind: RequestSetup, DurationSeconds: &hour, Action: json.RawMessage(`{"type":"agent_connection.create","version":1,"serviceType":"http","name":"GitHub","preset":"github"}`)},
		"packaged, timed": {Kind: RequestSetup, DurationSeconds: &hour, CredentialProvider: "github", CredentialName: "GitHub", ServiceType: "github", Markdown: "why"},
	}
	for name, input := range tests {
		created, status, err := client.CreateRequestWithStatus(context.Background(), input)
		if err != nil || status != http.StatusCreated {
			t.Fatalf("%s: status=%d err=%v", name, status, err)
		}
		if string(forwarded["kind"]) != `"`+string(input.Kind)+`"` {
			t.Fatalf("%s: forwarded kind = %s", name, forwarded["kind"])
		}
		if input.Action != nil {
			var want, sent, relayed any
			_ = json.Unmarshal(input.Action, &want)
			_ = json.Unmarshal(forwarded["action"], &sent)
			_ = json.Unmarshal(created.Action, &relayed)
			if !reflect.DeepEqual(want, sent) || !reflect.DeepEqual(want, relayed) {
				t.Fatalf("%s: action was changed on the way: sent=%s relayed=%s", name, forwarded["action"], created.Action)
			}
		}
		duration, present := forwarded["durationSeconds"]
		if present != (input.DurationSeconds != nil) || (present && string(duration) != "3600") {
			t.Fatalf("%s: forwarded durationSeconds = %s (present=%t)", name, duration, present)
		}
	}

	forwarded = nil
	zero, negative := 0, -60
	for name, input := range map[string]CreateRequestInput{
		"zero duration":                   {Kind: RequestAccessChange, DurationSeconds: &zero, Action: tests["renew"].Action},
		"negative duration":               {Kind: RequestAccessChange, DurationSeconds: &negative, Action: tests["renew"].Action},
		"duration on a context update":    {Kind: RequestContextUpdate, DurationSeconds: &hour, Action: tests["context update"].Action},
		"duration on a credential update": {Kind: RequestCredentialUpdate, DurationSeconds: &hour, ConnectionID: "c", CredentialID: "k", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "why"},
		"allow of the guard's class":      {Kind: RequestAccessChange, Action: json.RawMessage(`{"type":"agent_grant.allow","version":1,"connectionId":"connection-1","allow":{"class":"credential_minting"}}`)},
		"access kind without an action":   {Kind: RequestAccessChange, Markdown: "please"},
		"context kind without an action":  {Kind: RequestContextUpdate, Markdown: "# Deploys"},
	} {
		if _, _, err := client.CreateRequestWithStatus(context.Background(), input); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if forwarded != nil {
		t.Fatalf("a refused request reached the server: %v", forwarded)
	}
}
