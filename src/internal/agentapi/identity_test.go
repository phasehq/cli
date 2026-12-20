package agentapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func identityToken(prefix string) string {
	return prefix + strings.Repeat("a", 64) + ":" + strings.Repeat("b", 64) + ":" + strings.Repeat("c", 64) + ":" + strings.Repeat("d", 64)
}

// The config the Console sends says whose it is. The client asks no other
// route for it, and a config that names nobody says nothing.
func TestConfigNamesItsOrganisationAndPrincipal(t *testing.T) {
	var paths []string
	identity := `,"organisation":{"id":"org-1"},"principal":{"type":"user","id":"member-1"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"run":"` + testRun + `","configGeneration":1,"configEnv":{},"connections":[]` + identity + "}"))
	}))
	defer server.Close()
	for _, named := range []bool{true, false} {
		if !named {
			identity = ""
		}
		paths = nil
		client, err := NewClient(server.URL, identityToken("pss_user:v1:"), server.Client())
		if err != nil || client.Host() != server.URL {
			t.Fatalf("the client's host is %q: %v", client.Host(), err)
		}
		started, err := client.FetchConfig(context.Background(), testEnvelope("workflow-1"))
		if err != nil {
			t.Fatal(err)
		}
		refreshed, err := client.FetchConfig(context.Background(), testEnvelope("workflow-1"))
		if err != nil {
			t.Fatal(err)
		}
		for where, config := range map[string]*RuntimeConfig{"start": started, "refresh": refreshed} {
			if !named {
				if config.Organisation != nil || config.Principal != nil {
					t.Fatalf("%s: a config that names nobody was given an identity", where)
				}
				continue
			}
			if config.Organisation == nil || config.Organisation.ID != "org-1" || config.Principal == nil || *config.Principal != (RuntimePrincipal{Type: IdentityUser, ID: "member-1"}) {
				t.Fatalf("%s: %+v %+v", where, config.Organisation, config.Principal)
			}
		}
		if len(paths) != 2 || paths[0] != "POST /service/public/v1/agents/runtime/config/" || paths[1] != paths[0] {
			t.Fatalf("the client asked %v", paths)
		}
	}
	// The kinds are a config's principal types, by the token's own kind.
	for prefix, kind := range map[string]string{"pss_user:v1:": "user", "pss_agent:v1:": "agent", "pss_service:v2:": "service_account"} {
		client, err := NewClient(server.URL, identityToken(prefix), server.Client())
		if err != nil || client.TokenType().IdentityKind() != kind {
			t.Fatalf("a %s token is a %q: %v", prefix, client.TokenType().IdentityKind(), err)
		}
	}
}
