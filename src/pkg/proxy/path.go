package proxy

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"
)

func canonicalHTTPPath(value string) (string, error) {
	parsed, err := url.ParseRequestURI(value)
	if err != nil {
		// RequestURI rejects a plain path containing some valid escaped bytes;
		// fall back to treating the input as a path only.
		parsed = &url.URL{Path: value}
	}
	decoded, err := url.PathUnescape(parsed.EscapedPath())
	if err != nil || strings.ContainsRune(decoded, '\x00') {
		return "", errors.New("invalid HTTP path")
	}
	rooted := "/" + strings.TrimPrefix(decoded, "/")
	// S3 keeps dot segments, repeated slashes and a trailing slash in object
	// keys, so a rule matches the path as sent and never one cleaning changes.
	if !settledPath(rooted) {
		return "", errors.New("non-canonical HTTP path")
	}
	// Tomcat, Jetty and Spring drop ";params" from a segment before they
	// resolve dot segments, so "/public/..;/admin" is "/admin" to them, and
	// some servers read a backslash as a slash. A path one server would
	// resolve to another place is not compared with any rule either.
	if strings.ContainsRune(rooted, '\\') || !settledPath(trimPathParams(rooted)) {
		return "", errors.New("ambiguous HTTP path")
	}
	return rooted, nil
}

// settledPath reports whether cleaning a rooted path changes nothing but one
// trailing slash: it holds no dot segment and no repeated slash.
func settledPath(rooted string) bool {
	cleaned := path.Clean(rooted)
	return rooted == cleaned || (cleaned != "/" && rooted == cleaned+"/")
}

func globMatch(pattern, value string) bool {
	return globMatchWith(pattern, value, false)
}

// looseGlobMatch is globMatch for the comparisons that must not be dodged by
// respelling a path: it also matches when the pattern covers the path with
// letter case, one trailing slash, ";params" on any segment and a ".json"
// ending left out, which is how many servers route a request. Only what stops
// a call is compared this way (see ruleMatches in policy.go).
func looseGlobMatch(pattern, value string) bool {
	if globMatch(pattern, value) {
		return true
	}
	if len(pattern) > 1 {
		pattern = strings.TrimSuffix(pattern, "/")
	}
	loose := loosePath(value)
	if globMatchWith(pattern, loose, true) {
		return true
	}
	plain, formatted := withoutJSONEnding(loose)
	return formatted && globMatchWith(pattern, plain, true)
}

// withoutJSONEnding cuts a ".json" ending from a path that names something
// before it. GitLab, like any Rails or Grape API, routes /tokens.json as
// /tokens.
func withoutJSONEnding(value string) (string, bool) {
	const ending = ".json"
	if len(value) <= len(ending) || !strings.EqualFold(value[len(value)-len(ending):], ending) {
		return value, false
	}
	plain := value[:len(value)-len(ending)]
	if strings.HasSuffix(plain, "/") {
		return value, false
	}
	return plain, true
}

// loosePath drops ";params" from every segment, then one trailing slash.
// Tomcat, Jetty and Spring route /a;x/b as /a/b.
func loosePath(value string) string {
	value = trimPathParams(value)
	if len(value) > 1 && strings.HasSuffix(value, "/") {
		value = value[:len(value)-1]
	}
	return value
}

func trimPathParams(value string) string {
	if !strings.Contains(value, ";") {
		return value
	}
	segments := strings.Split(value, "/")
	for index, segment := range segments {
		if parameters := strings.IndexByte(segment, ';'); parameters >= 0 {
			segments[index] = segment[:parameters]
		}
	}
	return strings.Join(segments, "/")
}

// loosePathMatch compares a path.Match pattern with a request path the way
// looseGlobMatch does, in every spelling a server may route the path as (see
// looseSpellings). It is for the fixed path tables that name one operation of
// a service.
func loosePathMatch(pattern, requestPath string) bool {
	return loosePathMatchWithin(pattern, requestPath, false)
}

// loosePathMatchWithin is loosePathMatch, and with under set it also matches a
// path that lies under one the pattern matches: the pattern is compared with
// as many leading segments as it has itself.
func loosePathMatchWithin(pattern, requestPath string, under bool) bool {
	pattern = strings.ToLower(pattern)
	segments := strings.Count(pattern, "/")
	for _, spelling := range looseSpellings(requestPath) {
		if under {
			spelling = leadingSegments(spelling, segments)
		}
		matched, err := path.Match(pattern, spelling)
		if err != nil {
			return false
		}
		if matched {
			return true
		}
		if plain, formatted := withoutJSONEnding(spelling); formatted {
			if matched, _ := path.Match(pattern, plain); matched {
				return true
			}
		}
	}
	return false
}

// leadingSegments cuts a rooted path after its first count segments.
func leadingSegments(rooted string, count int) string {
	end := 0
	for segment := 0; segment <= count; segment++ {
		next := strings.IndexByte(rooted[end:], '/')
		if next < 0 {
			return rooted
		}
		if segment == count {
			return rooted[:end+next]
		}
		end += next + 1
	}
	return rooted
}

// looseSpellings returns a request path as the servers behind a guarded
// service may route it, in lower case and without ";params" or a trailing
// slash. Repeated slashes and dot segments are resolved before ";params" are
// dropped and after, because Tomcat, Jetty and Spring take "/a/..;/b" as "/b";
// and each is repeated with a backslash read as a slash.
func looseSpellings(requestPath string) []string {
	rooted := strings.ToLower("/" + requestPath)
	spellings := make([]string, 0, 4)
	add := func(spelling string) {
		spelling = loosePath(spelling)
		for _, existing := range spellings {
			if existing == spelling {
				return
			}
		}
		spellings = append(spellings, spelling)
	}
	for _, candidate := range []string{rooted, strings.ReplaceAll(rooted, `\`, "/")} {
		add(path.Clean(candidate))
		add(path.Clean(trimPathParams(candidate)))
	}
	return spellings
}

// guardPathMatch is loosePathMatch for a request, also tried with each path
// segment decoded on its own: GitLab and others take "group%2Fproject" as one
// segment, and an encoded slash must not carry a call past a rule.
func guardPathMatch(pattern string, requestURL *url.URL) bool {
	return guardPathMatchWithin(pattern, requestURL, false)
}

// guardPathPrefixMatch is guardPathMatch for a pattern that also covers every
// path under the ones it matches.
func guardPathPrefixMatch(pattern string, requestURL *url.URL) bool {
	return guardPathMatchWithin(pattern, requestURL, true)
}

func guardPathMatchWithin(pattern string, requestURL *url.URL, under bool) bool {
	if loosePathMatchWithin(pattern, requestURL.Path, under) {
		return true
	}
	segments := strings.Split(requestURL.EscapedPath(), "/")
	for index, segment := range segments {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return false
		}
		segments[index] = strings.ReplaceAll(decoded, "/", "%2F")
	}
	return loosePathMatchWithin(pattern, strings.Join(segments, "/"), under)
}

func globMatchWith(pattern, value string, foldCase bool) bool {
	var expression strings.Builder
	if foldCase {
		expression.WriteString("(?is)^")
	} else {
		expression.WriteString("(?s)^")
	}
	characters := []rune(pattern)
	for index := 0; index < len(characters); {
		character := characters[index]
		switch character {
		case '*':
			expression.WriteString(".*")
			for index+1 < len(characters) && characters[index+1] == '*' {
				index++
			}
		case '?':
			expression.WriteByte('.')
		case '[':
			translated, next, ok := translateGlobClass(characters, index+1)
			if ok {
				expression.WriteString(translated)
				index = next
				continue
			}
			expression.WriteString(`\[`)
		default:
			expression.WriteString(regexp.QuoteMeta(string(character)))
		}
		index++
	}
	expression.WriteByte('$')
	matched, err := regexp.MatchString(expression.String(), value)
	return err == nil && matched
}

// translateGlobClass mirrors Python fnmatchcase's bracket-class translation.
// start points just after '['; next is the rune after the closing ']'.
func translateGlobClass(pattern []rune, start int) (translated string, next int, ok bool) {
	end := start
	if end < len(pattern) && pattern[end] == '!' {
		end++
	}
	if end < len(pattern) && pattern[end] == ']' {
		end++
	}
	for end < len(pattern) && pattern[end] != ']' {
		end++
	}
	if end >= len(pattern) {
		return "", start, false
	}
	stuff := translateGlobClassStuff(pattern, start, end)
	switch stuff {
	case "":
		// An empty or wholly invalid range can never match. This fragment is
		// intentionally impossible but remains valid in Go's RE2 syntax.
		return `(?:a\A)`, end + 1, true
	case "!":
		return ".", end + 1, true
	}
	if stuff[0] == '!' {
		stuff = "^" + stuff[1:]
	} else if stuff[0] == '^' || stuff[0] == '[' {
		stuff = `\` + stuff
	}
	return "[" + stuff + "]", end + 1, true
}

func translateGlobClassStuff(pattern []rune, start, end int) string {
	containsHyphen := false
	for _, character := range pattern[start:end] {
		if character == '-' {
			containsHyphen = true
			break
		}
	}
	if !containsHyphen {
		return escapeGlobClassChunk(pattern[start:end], false)
	}

	chunks := make([][]rune, 0)
	cursor := start
	search := start + 1
	if start < end && pattern[start] == '!' {
		search = start + 2
	}
	for {
		dash := -1
		for index := search; index < end; index++ {
			if pattern[index] == '-' {
				dash = index
				break
			}
		}
		if dash < 0 {
			break
		}
		chunks = append(chunks, append([]rune(nil), pattern[cursor:dash]...))
		cursor = dash + 1
		search = dash + 3
	}
	if cursor < end {
		chunks = append(chunks, append([]rune(nil), pattern[cursor:end]...))
	} else if len(chunks) > 0 {
		chunks[len(chunks)-1] = append(chunks[len(chunks)-1], '-')
	}
	// CPython removes descending ranges because they are invalid in a regular
	// expression. Preserve any surrounding literals on either side.
	for index := len(chunks) - 1; index > 0; index-- {
		left, right := chunks[index-1], chunks[index]
		if len(left) > 0 && len(right) > 0 && left[len(left)-1] > right[0] {
			combined := append(append([]rune(nil), left[:len(left)-1]...), right[1:]...)
			chunks[index-1] = combined
			chunks = append(chunks[:index], chunks[index+1:]...)
		}
	}
	parts := make([]string, 0, len(chunks))
	for _, chunk := range chunks {
		parts = append(parts, escapeGlobClassChunk(chunk, true))
	}
	return strings.Join(parts, "-")
}

func escapeGlobClassChunk(chunk []rune, escapeHyphen bool) string {
	var escaped strings.Builder
	for _, character := range chunk {
		if character == '\\' || (escapeHyphen && character == '-') {
			escaped.WriteByte('\\')
		}
		escaped.WriteRune(character)
	}
	return escaped.String()
}
