package aiproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

type postgresRemoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *postgresRemoteAddrConn) RemoteAddr() net.Addr { return c.remote }

type plaintextPostgresObservation struct {
	startupReceived   bool
	identityMatched   bool
	credentialMatched bool
	credentialSent    bool
	forwarded         map[string]string
	error             error
}

// startPlaintextPostgresUpstream declines TLS and asks for authentication
// code authCode: 0 lets the client in without a password (trust), 3 asks for
// it in the clear and 5 for an MD5 hash.
func startPlaintextPostgresUpstream(t *testing.T, expectedUser, expectedPassword, expectedDatabase string, authCode uint32) (net.Listener, <-chan plaintextPostgresObservation) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	observed := make(chan plaintextPostgresObservation, 1)
	go func() {
		observation := plaintextPostgresObservation{}
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			observation.error = acceptErr
			observed <- observation
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		var sslRequest [8]byte
		if _, readErr := io.ReadFull(connection, sslRequest[:]); readErr != nil {
			observation.error = readErr
			observed <- observation
			return
		}
		if binary.BigEndian.Uint32(sslRequest[:4]) != 8 || binary.BigEndian.Uint32(sslRequest[4:]) != 80877103 {
			observation.error = errors.New("invalid SSLRequest")
			observed <- observation
			return
		}
		if _, writeErr := connection.Write([]byte{'N'}); writeErr != nil {
			observation.error = writeErr
			observed <- observation
			return
		}
		startup, readErr := readPGStartup(connection)
		if readErr != nil {
			// A non-loopback client must close immediately after the server refuses
			// TLS, before sending identity or credential material.
			observed <- observation
			return
		}
		observation.startupReceived = true
		params, parseErr := parsePGStartup(startup[4:])
		if parseErr != nil {
			observation.error = parseErr
			observed <- observation
			return
		}
		observation.identityMatched = params["user"] == expectedUser && params["database"] == expectedDatabase
		observation.forwarded = params
		if authCode != 0 {
			var salt []byte
			if authCode == 5 {
				salt = []byte{1, 2, 3, 4}
			}
			if writeErr := writePGAuth(connection, authCode, salt); writeErr != nil {
				observation.error = writeErr
				observed <- observation
				return
			}
			kind, payload, readErr := readPGMessage(connection)
			if readErr != nil {
				// The client hung up instead of answering.
				observed <- observation
				return
			}
			observation.credentialSent = kind == 'p'
			observation.credentialMatched = kind == 'p' && string(payload) == expectedPassword+"\x00"
		}
		if writeErr := writePGAuth(connection, 0, nil); writeErr != nil {
			observation.error = writeErr
			observed <- observation
			return
		}
		// A real server announces its session parameters and backend key
		// before ReadyForQuery; the adapter must relay the former and hide the
		// latter.
		_ = writePGParameter(connection, "server_version", "16.3")
		_ = writePGParameter(connection, "client_encoding", params["client_encoding"])
		_ = writePGMessage(connection, 'K', []byte{1, 2, 3, 4, 5, 6, 7, 8})
		if writeErr := writePGMessage(connection, 'Z', []byte{'I'}); writeErr != nil {
			observation.error = writeErr
		}
		observed <- observation
	}()
	return listener, observed
}

func TestPostgresPlaintextUpstreamIsRestrictedToEstablishedLoopback(t *testing.T) {
	const user, password, database = "phase-user", "test-live-password", "phase-db"
	binding := &binding{connection: agentapi.Connection{
		Protocol: "postgres",
		Hosts:    []agentapi.HostRule{{Match: "exact", Value: "database.internal", Port: 5432}},
	}}

	t.Run("established loopback", func(t *testing.T) {
		listener, observed := startPlaintextPostgresUpstream(t, user, password, database, 0)
		adapters := &protocolAdapters{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
		}}
		params := map[string]string{
			"user": "agent-decoy-user", "database": database, "application_name": "psql",
			"options": "-c search_path=tenant", "client_encoding": "LATIN1", "DateStyle": "ISO, DMY",
			"replication": "off", "_pq_.protocol": "x",
		}
		connection, statuses, err := adapters.connectPostgresUpstream(context.Background(), binding, user, password, params)
		if err != nil {
			t.Fatalf("loopback plaintext PostgreSQL was rejected: %v", err)
		}
		_ = connection.Close()
		observation := <-observed
		if observation.error != nil || !observation.startupReceived || !observation.identityMatched || observation.credentialSent {
			t.Fatalf("loopback plaintext handshake failed: %+v", observation)
		}
		for key, want := range map[string]string{
			"application_name": "psql", "options": "-c search_path=tenant", "client_encoding": "LATIN1", "DateStyle": "ISO, DMY",
		} {
			if got := observation.forwarded[key]; got != want {
				t.Fatalf("startup %s forwarded as %q, want %q (all: %v)", key, got, want, observation.forwarded)
			}
		}
		for _, dropped := range []string{"replication", "_pq_.protocol"} {
			if _, present := observation.forwarded[dropped]; present {
				t.Fatalf("startup %s must not reach the upstream: %v", dropped, observation.forwarded)
			}
		}
		got := map[string]string{}
		for _, status := range statuses {
			parts := bytesSplitNUL(status)
			if len(parts) >= 2 {
				got[parts[0]] = parts[1]
			}
		}
		if got["server_version"] != "16.3" || got["client_encoding"] != "LATIN1" {
			t.Fatalf("upstream parameter statuses were not collected: %v", got)
		}
	})

	t.Run("non-loopback established peer", func(t *testing.T) {
		listener, observed := startPlaintextPostgresUpstream(t, user, password, database, 3)
		adapters := &protocolAdapters{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			connection, err := (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &postgresRemoteAddrConn{
				Conn:   connection,
				remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5432},
			}, nil
		}}
		connection, _, err := adapters.connectPostgresUpstream(context.Background(), binding, user, password, map[string]string{"user": user, "database": database})
		if connection != nil || !errors.Is(err, errPostgresUpstreamTLSRequired) {
			t.Fatalf("non-loopback plaintext result=(%v,%v), want TLS-required failure", connection, err)
		}
		observation := <-observed
		if observation.error != nil || observation.startupReceived || observation.identityMatched || observation.credentialMatched {
			t.Fatalf("credential material was sent after non-loopback TLS refusal: %+v", observation)
		}
	})

	// Whatever holds a loopback port without TLS may not be the database, so
	// it is given neither the password nor an MD5 hash of it.
	for name, code := range map[string]uint32{"cleartext": 3, "md5": 5} {
		t.Run("loopback "+name+" password request", func(t *testing.T) {
			listener, observed := startPlaintextPostgresUpstream(t, user, password, database, code)
			adapters := &protocolAdapters{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
			}}
			connection, _, err := adapters.connectPostgresUpstream(context.Background(), binding, user, password, map[string]string{"user": user, "database": database})
			if connection != nil || !errors.Is(err, errPostgresUpstreamPlainAuth) {
				t.Fatalf("plaintext %s result=(%v,%v), want a refusal", name, connection, err)
			}
			if message, _, _ := postgresUpstreamClientFailure(err); !strings.Contains(message, "enable TLS or SCRAM") {
				t.Fatalf("refusal message %q does not say how to fix it", message)
			}
			if observation := <-observed; observation.error != nil || observation.credentialSent {
				t.Fatalf("a password answer was sent without TLS: %+v", observation)
			}
		})
	}
}

func TestPostgresUpstreamErrorsAreSafelyClassified(t *testing.T) {
	if code := postgresErrorSQLState([]byte("SERROR\x00C28P01\x00Mpassword authentication failed\x00\x00")); code != "28P01" {
		t.Fatalf("SQLSTATE=%q", code)
	}
	tests := []struct {
		err      error
		message  string
		sqlState string
		reason   string
	}{
		{errPostgresUpstreamCredentialRejected, "PostgreSQL upstream rejected the configured credential", "28P01", "upstream_credential_rejected"},
		{errPostgresUpstreamDatabaseUnavailable, "PostgreSQL upstream database is unavailable", "3D000", "upstream_database_unavailable"},
		{errPostgresUpstreamTLSRequired, "PostgreSQL upstream does not offer TLS; plaintext is allowed only for a loopback endpoint", "08006", "upstream_tls_required"},
		{errPostgresUpstreamUnavailable, "PostgreSQL upstream is unreachable", "08001", "upstream_unavailable"},
	}
	for _, test := range tests {
		message, sqlState, reason := postgresUpstreamClientFailure(test.err)
		if message != test.message || sqlState != test.sqlState || reason != test.reason {
			t.Fatalf("classification for %v = (%q,%q,%q)", test.err, message, sqlState, reason)
		}
	}
	setting := &postgresStartupSettingError{sqlState: "42704", message: "unrecognized configuration parameter \"bogus\"\x01\n" + strings.Repeat("z", 300)}
	message, sqlState, reason := postgresUpstreamClientFailure(fmt.Errorf("wrapped: %w", setting))
	if !strings.HasPrefix(message, "PostgreSQL upstream rejected a client startup setting: unrecognized configuration parameter \"bogus\"") ||
		strings.ContainsAny(message, "\x01\n") || len(message) > 260 || sqlState != "42704" || reason != "upstream_rejected_startup_setting" {
		t.Fatalf("setting rejection classified as (%q,%q,%q)", message, sqlState, reason)
	}
	if postgresErrorField([]byte("SFATAL\x00C42704\x00Munrecognized configuration parameter\x00\x00"), 'M') != "unrecognized configuration parameter" {
		t.Fatal("message field was not extracted")
	}
}

func TestPostgresSnapshotRejectsRefreshedCredential(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}

	initial := postgresProxySession(t, client, 1, "old-live-password")
	state, err := newRuntimeStateWithCapability(initial, "postgres-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	snapshot, err := state.protocolBinding("grant-pg", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.release()
	identity, _, err := postgresIdentity(snapshot.binding)
	if err != nil {
		t.Fatal(err)
	}

	refreshed := postgresProxySession(t, client, 2, "rotated-live-password")
	if err := state.replaceConfig(refreshed.Config); err != nil {
		t.Fatal(err)
	}
	if err := state.validateProtocolBinding(snapshot); err == nil {
		t.Fatal("stale PostgreSQL snapshot survived a config generation")
	}
	current, err := state.protocolBinding("grant-pg", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer current.release()
	refreshedIdentity, _, err := postgresIdentity(current.binding)
	if err != nil || refreshedIdentity == identity {
		t.Fatalf("refreshed PostgreSQL identity did not change: err=%v", err)
	}
}

func TestProtocolConnectionClosesPromptlyWhenAccessIsRevoked(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(postgresProxySession(t, client, 1, "live-password"), "postgres-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	snapshot, err := state.protocolBinding("grant-pg", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	route, err := routeForBinding(snapshot.binding, "postgres", 5432)
	if err != nil {
		t.Fatal(err)
	}
	proxySide, clientSide := net.Pipe()
	defer clientSide.Close()
	adapters := &protocolAdapters{state: state}
	stop := make(chan struct{})
	go adapters.watchProtocolRoute(context.Background(), proxySide, "grant-pg", route, 5432, stop)
	state.settleRefresh(&agentapi.Error{StatusCode: http.StatusUnauthorized, Code: airuntime.AccessRevokedCode})
	_ = clientSide.SetReadDeadline(time.Now().Add(time.Second))
	var value [1]byte
	if _, err := clientSide.Read(value[:]); err == nil {
		t.Fatal("revoked protocol connection remained open")
	}
	close(stop)
}

// A protocol connection ends by the clock only for what its Connection says:
// the credential's expiry or the grant's time limit. Nothing signals a state
// change then, as when the monitor is held up by a slow refresh. A Connection
// with neither stays open: the proxy has no time limit of its own.
func TestProtocolConnectionClosesAtItsConnectionsExpiryAndNeverOnItsOwn(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	watch := func(t *testing.T, limit func(*agentapi.Connection, time.Time)) net.Conn {
		t.Helper()
		state, err := newRuntimeStateWithCapability(postgresProxySession(t, client, 1, "live-password"), "postgres-runtime-capability")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(state.destroy)
		if limit != nil {
			state.mu.Lock()
			limit(&state.bindings[0].connection, time.Now().Add(200*time.Millisecond))
			state.mu.Unlock()
		}
		proxySide, clientSide := net.Pipe()
		stop := make(chan struct{})
		t.Cleanup(func() { close(stop); _ = clientSide.Close() })
		go (&protocolAdapters{state: state}).watchProtocolRoute(context.Background(), proxySide, "grant-pg",
			protocolRoute{protocol: "postgres", host: "database.internal", port: 5432}, 5432, stop)
		return clientSide
	}
	for name, limit := range map[string]func(*agentapi.Connection, time.Time){
		"the credential's expiry": func(connection *agentapi.Connection, at time.Time) { connection.CredentialExpiresAt = &at },
		"the grant's time limit":  func(connection *agentapi.Connection, at time.Time) { connection.GrantExpiresAt = &at },
	} {
		clientSide := watch(t, limit)
		_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := clientSide.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("protocol connection outlived %s: %v", name, err)
		}
	}
	clientSide := watch(t, nil)
	_ = clientSide.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := clientSide.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a protocol connection with no expiry of its own was closed: %v", err)
	}
}

func postgresProxySession(t *testing.T, client *agentapi.Client, generation int, password string) *airuntime.ProxySession {
	t.Helper()
	session := decodeTestSession(t, map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": generation, "configEnv": map[string]string{},
		"connections": []any{map[string]any{
			"grantId": "grant-pg", "connectionId": "pg", "credentialId": "pg-cred", "serviceType": "postgres", "protocol": "postgres",
			"hosts":       []any{map[string]any{"match": "exact", "value": "database.internal", "port": 5432}},
			"injection":   map[string]any{"action": "pg_handshake", "valueFrom": map[string]any{"source": "credential", "fields": map[string]string{"username": "username", "password": "password"}}},
			"identifiers": map[string]string{"username": "agent_db_user"}, "decoyMaterial": map[string]string{"password": "decoy-db-password"}, "agentEnv": map[string]string{},
			"secretMaterial": map[string]string{"username": "agent_db_user", "password": password},
			"authorization":  map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
		}},
	})
	ca, _, _, err := phaseproxy.GenerateCA(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &airuntime.ProxySession{Envelope: testEnvelope(), Identity: leakTestIdentity, Config: session, Client: client, CA: ca}
}

func TestPGStartupPacketForwardsClientSettingsDeterministically(t *testing.T) {
	packet := pgStartupPacket("managed", "appdb", map[string]string{
		"options": "-c search_path=tenant", "DateStyle": "ISO", "user": "ignored", "database": "ignored",
	})
	if binary.BigEndian.Uint32(packet[:4]) != uint32(len(packet)) || binary.BigEndian.Uint32(packet[4:8]) != 196608 {
		t.Fatalf("startup header=%x", packet[:8])
	}
	if got, want := string(packet[8:]), "user\x00managed\x00database\x00appdb\x00application_name\x00phase-ai-proxy\x00DateStyle\x00ISO\x00options\x00-c search_path=tenant\x00\x00"; got != want {
		t.Fatalf("startup payload=%q, want %q", got, want)
	}
	named := string(pgStartupPacket("managed", "appdb", map[string]string{"application_name": "psql"})[8:])
	if strings.Contains(named, "phase-ai-proxy") || !strings.Contains(named, "application_name\x00psql\x00") {
		t.Fatalf("client application_name was not kept: %q", named)
	}
	for value, want := range map[string]bool{"": false, "off": false, "0": false, "false": false, "true": true, "database": true, "1": true} {
		if got := postgresReplicationRequested(value); got != want {
			t.Fatalf("replication=%q requested=%v, want %v", value, got, want)
		}
	}
}

func TestPostgresCredentialChangeStatements(t *testing.T) {
	for sql, want := range map[string]string{
		"ALTER ROLE CURRENT_USER PASSWORD 'agent-chosen'":                        "ALTER ROLE ... PASSWORD",
		`alter user "app" with encrypted password 'SCRAM-SHA-256$4096:x'`:        "ALTER USER ... PASSWORD",
		"ALTER/**/ROLE app PASSWORD 'x'":                                         "ALTER ROLE ... PASSWORD",
		"SELECT 1; CREATE ROLE agent LOGIN PASSWORD 'x'":                         "CREATE ROLE",
		"-- setup\ncreate user agent":                                            "CREATE USER",
		"CREATE GROUP admins":                                                    "CREATE GROUP",
		"DO $$BEGIN IF true THEN CREATE ROLE agent LOGIN; END IF; END$$":         "CREATE ROLE",
		"DO $body$ BEGIN ALTER ROLE current_user PASSWORD 'x'; END $body$":       "ALTER ROLE ... PASSWORD",
		"SELECT '--'; ALTER ROLE app PASSWORD 'x'":                               "ALTER ROLE ... PASSWORD",
		`SELECT E'it\'s'; ALTER ROLE app PASSWORD 'x'`:                           "ALTER ROLE ... PASSWORD",
		"SELECT $$'$$; ALTER ROLE app PASSWORD 'x'":                              "ALTER ROLE ... PASSWORD",
		"/* /* */ ' */ ALTER ROLE app PASSWORD 'x'":                              "ALTER ROLE ... PASSWORD",
		"SELECT password FROM users":                                             "",
		"ALTER ROLE app SET search_path = app; SELECT password FROM users":       "",
		"INSERT INTO tasks VALUES ('create user page'), ('alter role password')": "",
		"-- create role later\nSELECT 1":                                         "",
		"CREATE USER MAPPING FOR CURRENT_USER SERVER s OPTIONS (password 'x')":   "",
		"ALTER USER MAPPING FOR app SERVER s OPTIONS (SET password 'x')":         "",
		"CREATE TABLE create_role_log (password text)":                           "",
		"DO LANGUAGE plpgsql $$BEGIN CREATE ROLE agent; END$$":                   "CREATE ROLE",
		"CREATE OR REPLACE FUNCTION f() AS $f$ ALTER ROLE app PASSWORD 'x' $f$":  "ALTER ROLE ... PASSWORD",
		"SELECT $$CREATE ROLE example$$":                                         "",
		"INSERT INTO documents(body) VALUES ($$CREATE ROLE example$$)":           "",
		"INSERT INTO t VALUES (1) ON CONFLICT DO UPDATE SET b = $$CREATE ROLE$$": "",
		"ALTER ROLE CURRENT_USER -- note\r PASSWORD 'x'":                         "ALTER ROLE ... PASSWORD",
		"-- harmless\rALTER ROLE CURRENT_USER PASSWORD 'chosen'":                 "ALTER ROLE ... PASSWORD",
		`SELECT 'x\''; ALTER ROLE app PASSWORD 'p'; --'`:                         "ALTER ROLE ... PASSWORD",
		"DO 'BEGIN ALTER ROLE CURRENT_USER PASSWORD ''chosen''; END'":            "ALTER ROLE ... PASSWORD",
		"DO 'BEGIN RAISE NOTICE ''--''; CREATE ROLE agent; END'":                 "CREATE ROLE",
		"DO 'BEGIN ALTER ROLE app '\n'PASSWORD ''x''; END'":                      "ALTER ROLE ... PASSWORD",
		`DO E'BEGIN \x41LTER ROLE app PASSWORD \'x\'; END'`:                      "ALTER ROLE ... PASSWORD",
		`DO U&'BEGIN \0041LTER ROLE app PASSWORD ''x''; END'`:                    "ALTER ROLE ... PASSWORD",
		"DO U&'BEGIN !0041LTER ROLE app PASSWORD ''x''; END' UESCAPE '!'":        "ALTER ROLE ... PASSWORD",
		"CREATE FUNCTION f() AS 'BEGIN CREATE ROLE agent; END' LANGUAGE plpgsql": "CREATE ROLE",
		"SELECT 'DO', 'CREATE ROLE example'":                                     "",
		// SQL that a DO block or function body builds at run time is refused.
		"DO $$ BEGIN EXECUTE 'ALTER ROLE CURRENT_USER PASSWORD ''chosen'''; END $$;":                 pgDynamicSQL,
		"DO $$ BEGIN EXECUTE 'ALTER ROLE CURRENT_USER ' || 'PASSWORD ''chosen'''; END $$;":           pgDynamicSQL,
		"DO $$ BEGIN EXECUTE format('ALTER %s CURRENT_USER PASSWORD %L', 'ROLE', 'chosen'); END $$;": pgDynamicSQL,
		"DO 'BEGIN EXECUTE ''SELECT 1''; END'":                                                       pgDynamicSQL,
		"CREATE FUNCTION f(q text) RETURNS void AS $f$ BEGIN EXECUTE q; END $f$ LANGUAGE plpgsql":    pgDynamicSQL,
		"DO $$ BEGIN GRANT EXECUTE ON FUNCTION f() TO app; END $$":                                   "",
		"PREPARE q AS SELECT 1; EXECUTE q":                                                           "",
		"GRANT EXECUTE ON FUNCTION f() TO app":                                                       "",
		"DO $$ BEGIN PERFORM execute_count FROM jobs; END $$":                                        "",
		"CREATE FUNCTION g() RETURNS int AS $g$ SELECT count(*) FROM jobs $g$ LANGUAGE sql":          "",
	} {
		if got := pgCredentialChange(sql); got != want {
			t.Errorf("pgCredentialChange(%q) = %q, want %q", sql, got, want)
		}
	}
	// A DO body may follow a LANGUAGE clause that names the language in any
	// identifier or string spelling.
	for _, language := range []string{
		"plpgsql", `"plpgsql"`, `U&"plpgsql"`, `u&"pl!0070gsql" UESCAPE '!'`, `U&"plpgsql" -- c` + "\r" + `UESCAPE $$!$$`,
		"'plpgsql'", "E'plpgsql'", "$$plpgsql$$", `U&'pl!0070gsql' UESCAPE E'!'`,
	} {
		sql := "DO LANGUAGE " + language + " 'BEGIN CREATE ROLE agent; END'"
		if got := pgCredentialChange(sql); got != "CREATE ROLE" {
			t.Errorf("pgCredentialChange(%q) = %q, want %q", sql, got, "CREATE ROLE")
		}
	}
	nested := "CREATE ROLE agent"
	for _, tag := range []string{"$a$", "$b$", "$c$", "$d$", "$e$"} {
		nested = "DO " + tag + nested + tag
		if got := pgCredentialChange(nested); got == "" {
			t.Errorf("pgCredentialChange(%q) = %q", nested, got)
		}
	}
	if got := pgCredentialChange(nested); got != pgNestedTooDeep {
		t.Errorf("pgCredentialChange(%q) = %q, want %q", nested, got, pgNestedTooDeep)
	}
}

func TestPostgresProxyRefusesCredentialChanges(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(postgresProxySession(t, client, 1, "live-password"), "postgres-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	events, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	// The blocked statements below are of one kind, and the event of each is read.
	recordEveryEvent(events)
	snapshot, err := state.protocolBinding("grant-pg", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.release()
	clientPeer, clientSide := net.Pipe()
	upstreamSide, upstreamPeer := net.Pipe()
	defer clientPeer.Close()
	defer upstreamPeer.Close()
	_ = upstreamPeer.SetDeadline(time.Now().Add(5 * time.Second))
	go (&protocolAdapters{state: state, events: events}).proxyPGMessages(clientSide, upstreamSide, snapshot.binding)

	parse := func(query string) []byte { return append([]byte("s1\x00"+query+"\x00"), 0, 1, 0, 0, 0, 23) }
	for _, step := range []struct {
		kind    byte
		payload []byte
		blocked bool
	}{
		{'Q', []byte("SELECT 1\x00"), false},
		{'Q', []byte("ALTER ROLE CURRENT_USER PASSWORD 'agent-chosen-password'\x00"), true},
		{'P', parse("CREATE ROLE agent LOGIN PASSWORD 'agent-chosen-password'"), true},
		{'B', []byte("\x00s1\x00\x00\x00\x00\x01\x00\x00\x00\x017\x00\x00"), false},
		{'P', parse("SELECT $1::int"), false},
		{'Q', []byte("DO $a$DO $b$DO $c$DO $d$DO $e$SELECT 1$e$$d$$c$$b$$a$\x00"), true},
		{'Q', []byte("DO $$BEGIN EXECUTE 'ALTER ROLE CURRENT_USER ' || 'PASSWORD ''agent-chosen-password'''; END$$\x00"), true},
	} {
		go func() { _ = writePGMessage(clientPeer, step.kind, step.payload) }()
		kind, payload, err := readPGMessage(upstreamPeer)
		if err != nil || kind != step.kind {
			t.Fatalf("upstream received %q err=%v, want %q", kind, err, step.kind)
		}
		if !step.blocked {
			if !bytes.Equal(payload, step.payload) {
				t.Fatalf("allowed message was changed: %q", payload)
			}
			continue
		}
		if bytes.Contains(payload, []byte("agent-chosen-password")) || !bytes.Contains(payload, []byte("RAISE EXCEPTION")) ||
			!bytes.Contains(payload, []byte("Phase blocked PostgreSQL")) {
			t.Fatalf("credential change reached the upstream: %q", payload)
		}
		if bytes.Contains(step.payload, []byte("EXECUTE")) && !bytes.Contains(payload, []byte("could not be checked")) {
			t.Fatalf("dynamic SQL was refused without saying it could not be checked: %q", payload)
		}
		if kind == 'P' && (!bytes.HasPrefix(payload, []byte("s1\x00DO ")) || !bytes.HasSuffix(payload, []byte("\x00\x00\x01\x00\x00\x00\x17"))) {
			t.Fatalf("refused Parse lost its statement name or parameter types: %q", payload)
		}
	}
	files := spoolJSONFiles(t, spoolDirectory)
	if len(files) != 4 {
		t.Fatalf("blocked statements recorded %d events, want 4", len(files))
	}
	for _, file := range files {
		recorded, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(recorded, []byte(`"credential_minting_blocked"`)) || bytes.Contains(recorded, []byte("agent-chosen-password")) {
			t.Fatalf("blocked statement event=%s", recorded)
		}
	}
}

func writePGParameter(writer io.Writer, key, value string) error {
	return writePGMessage(writer, 'S', []byte(key+"\x00"+value+"\x00"))
}

// What an upstream announces during login is held until login ends, so how
// many settings and how many bytes of them are bounded.
func TestPostgresUpstreamLoginSettingsAreBounded(t *testing.T) {
	binding := &binding{connection: agentapi.Connection{
		Protocol: "postgres",
		Hosts:    []agentapi.HostRule{{Match: "exact", Value: "database.internal", Port: 5432}},
	}}
	for name, announce := range map[string]func(net.Conn){
		"many settings": func(c net.Conn) {
			for index := 0; index <= maxPGParameterStatuses; index++ {
				if writePGParameter(c, fmt.Sprintf("setting_%d", index), "on") != nil {
					return
				}
			}
		},
		"large settings": func(c net.Conn) {
			for index := 0; index < 4; index++ {
				if writePGParameter(c, fmt.Sprintf("setting_%d", index), strings.Repeat("x", 32<<10)) != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				var sslRequest [8]byte
				if _, err := io.ReadFull(connection, sslRequest[:]); err != nil {
					return
				}
				_, _ = connection.Write([]byte{'N'})
				if _, err := readPGStartup(connection); err != nil {
					return
				}
				_ = writePGAuth(connection, 0, nil)
				announce(connection)
				_ = writePGMessage(connection, 'Z', []byte{'I'})
			}()
			adapters := &protocolAdapters{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
			}}
			connection, _, err := adapters.connectPostgresUpstream(context.Background(), binding, "phase-user", "test-live-password", map[string]string{"database": "phase-db"})
			if connection != nil || !errors.Is(err, errPostgresUpstreamProtocol) {
				t.Fatalf("an unbounded login was accepted: (%v, %v)", connection, err)
			}
		})
	}
}
