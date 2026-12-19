package phase

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strings"

	"github.com/phasehq/cli/internal/agentapi"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
)

var secretReference = regexp.MustCompile(`\$\{([^}]+)\}`)

const (
	maxReferenceDepth   = 25
	maxReferenceLookups = 10000
	maxReferenceCalls   = 1_000_000
	maxReferenceReads   = 100
	maxReferenceBytes   = 16 << 20
)

var errReferencesStopped = errors.New("references were not resolved")

func referencesStopped(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errReferencesStopped, fmt.Sprintf(format, args...))
}

func unreadable(err error) bool {
	var refusal *agentapi.AppSecretsError
	return errors.As(err, &refusal) && refusal.StatusCode >= 400 && refusal.StatusCode < 500 &&
		refusal.StatusCode != http.StatusTooManyRequests
}

type referenceResolver struct {
	backend *AgentBackend
	strict  bool
	// whole is the path of origin that results hold all of: "*" every path, "" none.
	origin  string
	whole   string
	results []sdk.SecretResult
	held    map[string]int
	done    map[int]bool
	read    map[string]*referencedEnvironment
	// followed is what each reference gave, by environment, path and key, at
	// each depth: a deeper visit reaches the depth limit sooner.
	followed map[string]map[int]followedReference
	calls    int
	bytes    int
}

type followedReference struct {
	value string
	found bool
}

type referencedEnvironment struct {
	values map[string]string
	err    error
}

func environmentID(target agentTarget) string {
	return target.appID + "\x00" + strings.ToLower(target.env)
}

func referenceKey(path, key string) string {
	return path + "\x00" + key
}

func normalizeReferencePath(path string) string {
	return "/" + strings.Join(strings.FieldsFunc(path, func(r rune) bool { return r == '/' }), "/")
}

// readable: the environment is listed, a grant allows reading it now, and the
// Agent holds its seed.
func (t agentTarget) readable() bool {
	return t.canRead && t.key.Environment.Name != "" && t.key.WrappedSeed != ""
}

// parseReference reads [app::][env.][path/]KEY.
func parseReference(reference, env string) (app string, crossApp bool, envName, path, key string, err error) {
	body := reference
	if name, rest, found := strings.Cut(body, "::"); found {
		app, crossApp, body = name, true, rest
	}
	envName = env
	name, rest, named := strings.Cut(body, ".")
	if named {
		envName, body = name, rest
	}
	if crossApp && (!named || envName == "") {
		return "", false, "", "", "", fmt.Errorf("invalid reference '%s': cross-app references must specify an environment", reference)
	}
	path, key = "/", body
	if slash := strings.LastIndex(body, "/"); slash != -1 {
		path, key = normalizeReferencePath(body[:slash]), body[slash+1:]
	}
	return app, crossApp, envName, path, key, nil
}

func (b *AgentBackend) resolveReferences(ctx context.Context, target agentTarget, results []sdk.SecretResult, whole string, strict bool) error {
	resolver := &referenceResolver{
		backend: b, strict: strict, origin: environmentID(target), whole: whole, results: results,
		held: make(map[string]int, len(results)), done: map[int]bool{}, read: map[string]*referencedEnvironment{},
		followed: map[string]map[int]followedReference{},
	}
	for index, result := range results {
		resolver.held[referenceKey(normalizeReferencePath(result.Path), result.Key)] = index
	}
	for index := range results {
		if !secretReference.MatchString(results[index].Value) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(results[index].Type), sdk.SecretTypeConfig) {
			results[index].Type = sdk.SecretTypeSecret
		}
		resolved, err := resolver.resolve(ctx, results[index].Value, target, nil)
		if err != nil {
			if strict || errors.Is(err, errReferencesStopped) {
				return fmt.Errorf("failed to resolve references in key %s: %w", results[index].Key, err)
			}
			continue
		}
		results[index].Value = resolved
		resolver.done[index] = true
	}
	return nil
}

func (r *referenceResolver) resolve(ctx context.Context, value string, current agentTarget, visited map[string]bool) (string, error) {
	var resolved strings.Builder
	end := 0
	for _, match := range secretReference.FindAllStringSubmatchIndex(value, -1) {
		replacement, found, err := r.lookup(ctx, value[match[2]:match[3]], current, visited)
		if err != nil {
			return "", err
		}
		if !found {
			replacement = value[match[0]:match[1]]
		}
		if r.bytes += len(replacement); r.bytes > maxReferenceBytes {
			return "", referencesStopped("one call resolves at most %d MiB of referenced values", maxReferenceBytes>>20)
		}
		resolved.WriteString(value[end:match[0]])
		resolved.WriteString(replacement)
		end = match[1]
	}
	resolved.WriteString(value[end:])
	return resolved.String(), nil
}

func (r *referenceResolver) lookup(ctx context.Context, reference string, current agentTarget, visited map[string]bool) (string, bool, error) {
	if r.calls++; r.calls > maxReferenceCalls {
		return "", false, referencesStopped("one call looks up references at most %d times", maxReferenceCalls)
	}
	if len(visited)+1 >= maxReferenceDepth {
		return r.left(fmt.Errorf("reference ${%s} was not followed: a chain of references holds at most %d secrets", reference, maxReferenceDepth))
	}
	appName, crossApp, envName, path, key, err := parseReference(reference, current.env)
	if err != nil {
		return "", false, fmt.Errorf("failed to resolve reference ${%s}: %w", reference, err)
	}
	appID := current.appID
	if crossApp {
		appID = ""
	}
	target, err := r.backend.target(appName, envName, appID, "read")
	if err != nil {
		return r.unread(err, appName, envName)
	}
	id := environmentID(target)
	canonical := id + "\x00" + referenceKey(path, key)
	if visited[canonical] {
		return "", false, fmt.Errorf("circular reference detected: ${%s}", reference)
	}
	depths, seen := r.followed[canonical]
	if !seen {
		if len(r.followed) >= maxReferenceLookups {
			return "", false, referencesStopped("one call resolves at most %d references", maxReferenceLookups)
		}
		depths = map[int]followedReference{}
		r.followed[canonical] = depths
	}
	if known, ok := depths[len(visited)]; ok {
		return known.value, known.found, nil
	}
	value, found, err := r.follow(ctx, reference, target, id, canonical, path, key, visited)
	if err == nil {
		depths[len(visited)] = followedReference{value, found}
	}
	return value, found, err
}

func (r *referenceResolver) follow(ctx context.Context, reference string, target agentTarget, id, canonical, path, key string, visited map[string]bool) (string, bool, error) {
	value, found := "", false
	if index, held := r.held[referenceKey(path, key)]; held && id == r.origin {
		if r.done[index] {
			return r.results[index].Value, true, nil
		}
		value, found = r.results[index].Value, true
	} else if id != r.origin || (r.whole != "*" && r.whole != path) {
		if !r.strict && !target.readable() {
			return "", false, nil
		}
		environment := r.environment(ctx, target, id, path)
		switch {
		case errors.Is(environment.err, errReferencesStopped):
			return "", false, environment.err
		case environment.err != nil && !r.strict && !unreadable(environment.err):
			return "", false, referencesStopped("app %q env %q could not be read: %v", target.appLabel, target.envLabel, environment.err)
		case environment.err != nil:
			return r.unread(environment.err, target.appLabel, target.envLabel)
		}
		value, found = environment.values[referenceKey(path, key)]
	}
	if !found {
		return r.left(fmt.Errorf("reference ${%s} could not be resolved: key %q not found in app %q env %q path %q",
			reference, key, target.appLabel, target.envLabel, path))
	}
	if secretReference.MatchString(value) {
		nested := maps.Clone(visited)
		if nested == nil {
			nested = map[string]bool{}
		}
		nested[canonical] = true
		var err error
		if value, err = r.resolve(ctx, value, target, nested); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

func (r *referenceResolver) unread(err error, app, env string) (string, bool, error) {
	return r.left(fmt.Errorf("failed to fetch referenced secrets for app %q env %q: %w", app, env, err))
}

func (r *referenceResolver) left(err error) (string, bool, error) {
	if r.strict {
		return "", false, err
	}
	return "", false, nil
}

func (r *referenceResolver) environment(ctx context.Context, target agentTarget, id, path string) *referencedEnvironment {
	id += "\x00" + path
	if known, ok := r.read[id]; ok {
		return known
	}
	if len(r.read) >= maxReferenceReads {
		return &referencedEnvironment{err: referencesStopped("one call reads at most %d referenced paths", maxReferenceReads)}
	}
	secrets, err := r.backend.list(ctx, target, agentapi.AppSecretsQuery{AppID: target.appID, Env: target.env, Path: path, Raw: true})
	environment := &referencedEnvironment{values: make(map[string]string, len(secrets)), err: agentError(err)}
	for _, secret := range secrets {
		environment.values[referenceKey(normalizeReferencePath(secret.Path), secret.Key)] = secret.Value
	}
	r.read[id] = environment
	return environment
}
