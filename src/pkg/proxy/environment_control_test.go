package proxy

import (
	"slices"
	"testing"
)

func TestRuntimeControlEnvironmentKey(t *testing.T) {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "NO_PROXY", "no_proxy", "ALL_PROXY", "PHASE_AI_ENABLED", "PHASE_AI_RUN_ENVIRONMENT", "PHASE_AI_CA_BUNDLE", "SSL_CERT_FILE", "AWS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "PGSSLROOTCERT", "JAVA_TOOL_OPTIONS"} {
		if !RuntimeControlEnvironmentKey(key) {
			t.Fatalf("%s must be a runtime control key", key)
		}
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "PGHOST", "PGPORT", "PGPASSWORD", "PGSSLMODE", "PATH"} {
		if RuntimeControlEnvironmentKey(key) {
			t.Fatalf("%s must stay exported without the proxy", key)
		}
	}
}

// A phase ai run or phase ai exec names the file it keeps its command's
// current environment in. The name is the session's own like PHASE_AI_ENABLED:
// it is in the reserved names, so phase run never lets an app secret take it,
// and nothing the Console sends can set it. A proxy that keeps no such file,
// as the hook daemon's, sets nothing and reserves nothing more than before.
func TestCompiledEnvironmentNamesTheRunsFileAndReservesIt(t *testing.T) {
	const file = "/home/dev/.phase/ai/run/4242-0123456789abcdef/env.sh"
	options := EnvironmentOptions{ProxyURL: "http://phase:capability@127.0.0.1:9543", CABundlePath: "/bundle.pem", RunEnvironmentFile: file}
	plan, err := CompileProcessEnvironment(options)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Set[RunEnvironmentKey] != file || RunEnvironmentKey != "PHASE_AI_RUN_ENVIRONMENT" {
		t.Fatalf("%s = %q, want %q", RunEnvironmentKey, plan.Set[RunEnvironmentKey], file)
	}
	reserved := SplitReservedEnvironment(plan.Set[ReservedEnvironmentKey])
	if !slices.Contains(reserved, RunEnvironmentKey) {
		t.Fatalf("%s does not list %s: %q", ReservedEnvironmentKey, RunEnvironmentKey, plan.Set[ReservedEnvironmentKey])
	}
	if !ReservedRunEnvironmentKey(RunEnvironmentKey, reserved) || !ReservedRunEnvironmentKey("phase_ai_run_environment", nil) {
		t.Fatalf("phase run may inject a secret over %s", RunEnvironmentKey)
	}
	for label, mutate := range map[string]func(*EnvironmentOptions){
		"configEnv": func(o *EnvironmentOptions) { o.ConfigEnv = map[string]string{RunEnvironmentKey: "/tmp/other.sh"} },
		"agentEnv": func(o *EnvironmentOptions) {
			o.AgentEnv = map[string]string{RunEnvironmentKey: "/tmp/other.sh"}
			o.EnvironmentBindings = []EnvironmentBinding{{Name: RunEnvironmentKey, Action: "set", Source: "decoy", SourceField: "token"}}
		},
	} {
		supplied := options
		mutate(&supplied)
		if _, err := CompileProcessEnvironment(supplied); err == nil {
			t.Errorf("%s replaced %s", label, RunEnvironmentKey)
		}
	}
	// The child gets the path whatever it inherited under that name.
	environment, err := ApplyProcessEnvironment([]string{RunEnvironmentKey + "=/stale/env.sh", "KEEP=1"}, plan)
	if err != nil || !slices.Contains(environment, RunEnvironmentKey+"="+file) || slices.Contains(environment, RunEnvironmentKey+"=/stale/env.sh") || !slices.Contains(environment, "KEEP=1") {
		t.Fatalf("child environment = %v, err %v", environment, err)
	}

	options.RunEnvironmentFile = ""
	plain, err := CompileProcessEnvironment(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, set := plain.Set[RunEnvironmentKey]; set || slices.Contains(SplitReservedEnvironment(plain.Set[ReservedEnvironmentKey]), RunEnvironmentKey) {
		t.Fatalf("a proxy with no file of its own names one: %v", plain.Set)
	}
}
