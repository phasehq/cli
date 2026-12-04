package agentsdk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSetupRequestsResumeAndCancelThroughAuthenticatedTransport(t *testing.T) {
	var requestCount, cancellationCount int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer Agent durable" {
			t.Error("request did not carry the token")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/agents/requests/":
			var input CreateRequestInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
			}
			if input.WorkflowID != "workflow-1" || input.Kind != RequestSetup || input.ServiceType != "postgres" || input.CredentialProvider != "postgres" || input.CredentialName != "Reporting database" || input.RelatedRequestID != "earlier-request" {
				t.Errorf("incorrect setup request: %+v", input)
			}
			requestCount++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"schemaVersion":1,"id":"setup-1","kind":"setup","credentialProvider":"postgres","credentialName":"Reporting database","status":"pending","relatedRequestId":"earlier-request","progress":{"revision":"draft-1","stage":"selecting_credential"}}`))
		case "GET /v1/agents/requests/":
			if r.URL.Query().Get("workflowId") != "workflow&other=value" || len(r.URL.Query()) != 1 {
				t.Errorf("workflow query was not safely encoded: %v", r.URL.Query())
			}
			_, _ = w.Write([]byte(`{"schemaVersion":1,"requests":[{"id":"setup-1","kind":"setup","credentialProvider":"postgres","credentialName":"Reporting database","markdown":"Read the reporting database","status":"pending","progress":{"revision":"draft-2","stage":"ready_for_review","credentialId":"credential-1","credentialName":"Reporting database","credentialProvider":"postgres","credentialRevision":"credential-v1","connectionId":"connection-1","grantId":"grant-1"}}]}`))
		case "POST /v1/agents/requests/setup-1/cancel/":
			var body map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 0 {
				t.Errorf("cancel should carry only an empty object: %v", err)
			}
			cancellationCount++
			_, _ = w.Write([]byte(`{"schemaVersion":1,"id":"setup-1","status":"cancelled","progress":{"revision":"draft-2","stage":"ready_for_review","credentialId":"credential-1"}}`))
		default:
			t.Errorf("unexpected endpoint: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{BaseURL: server.URL, Authentication: AgentAuthentication("durable")})
	if err != nil {
		t.Fatal(err)
	}
	created, err := createRequest(client, context.Background(), CreateRequestInput{
		WorkflowID: "workflow-1",
		Kind:       RequestSetup, ServiceType: "postgres", CredentialProvider: "postgres", CredentialName: "Reporting database",
		Markdown: "Read the reporting database", RelatedRequestID: "earlier-request",
	})
	if err != nil || created.ID != "setup-1" || created.Progress == nil || created.Progress.Revision != "draft-1" {
		t.Fatalf("create: %+v, %v", created, err)
	}
	pending, err := client.ListPendingRequests(context.Background(), "workflow&other=value")
	if err != nil || len(pending.Requests) != 1 || pending.Requests[0].Markdown != "Read the reporting database" ||
		pending.Requests[0].Progress.CredentialID != "credential-1" || pending.Requests[0].Progress.CredentialName != "Reporting database" ||
		pending.Requests[0].Progress.CredentialProvider != "postgres" || pending.Requests[0].Progress.CredentialRevision != "credential-v1" ||
		pending.Requests[0].Progress.ConnectionID != "connection-1" || pending.Requests[0].Progress.GrantID != "grant-1" {
		t.Fatalf("pending lookup: %+v, %v", pending, err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		cancelled, err := client.CancelRequest(context.Background(), created.ID)
		if err != nil || cancelled.Status != RequestCancelled || cancelled.Progress.CredentialID != "credential-1" {
			t.Fatalf("cancel: %+v, %v", cancelled, err)
		}
	}
	if requestCount != 1 || cancellationCount != 2 {
		t.Fatalf("resuming or cancelling unexpectedly recreated the request: creates=%d cancels=%d", requestCount, cancellationCount)
	}
}

func TestSetupAndCredentialUpdateRequestValidation(t *testing.T) {
	var received []CreateRequestInput
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input CreateRequestInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		received = append(received, input)
		_, _ = w.Write([]byte(`{"id":"request-1","status":"pending"}`))
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{BaseURL: server.URL, Authentication: AgentAuthentication("durable")})
	if err != nil {
		t.Fatal(err)
	}
	valid := []CreateRequestInput{
		{Kind: RequestSetup, ServiceType: "aws", CredentialProvider: "aws", CredentialName: "AWS - EC2, RDS, S3 full access", Markdown: "Set up deployment access"},
		{Kind: RequestCredentialUpdate, ConnectionID: "connection-1", CredentialID: "credential-1", CredentialProvider: "aws", CredentialName: "AWS - EC2, RDS, S3 full access", RelatedRequestID: "setup-1", Markdown: "Update AWS permissions"},
	}
	for _, input := range valid {
		if _, err := createRequest(client, context.Background(), input); err != nil {
			t.Fatalf("valid %s request rejected: %v", input.Kind, err)
		}
	}
	invalid := []CreateRequestInput{
		{Kind: RequestSetup, ServiceType: "aws", CredentialProvider: "aws", Markdown: "Missing credential name"},
		{Kind: RequestCredentialUpdate, ConnectionID: "connection-1", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "Missing credential ID"},
		{Kind: RequestCredentialUpdate, CredentialID: "credential-1", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "Missing Connection"},
		{Kind: RequestSetup, ServiceType: "aws", ConnectionID: "connection-1", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "Unexpected Connection"},
		{Kind: RequestSetup, ServiceType: "aws", CredentialProvider: "aws/provider", CredentialName: "AWS", Markdown: "Invalid provider"},
	}
	for _, input := range invalid {
		if _, err := createRequest(client, context.Background(), input); err == nil {
			t.Fatalf("invalid %s request was transmitted", input.Kind)
		}
	}
	if len(received) != len(valid) || received[1].CredentialName != "AWS - EC2, RDS, S3 full access" {
		t.Fatalf("invalid requests reached transport or credential name was lost: %+v", received)
	}
	if _, err := client.CancelRequest(context.Background(), " "); err == nil {
		t.Fatal("empty cancellation ID accepted")
	}
}
