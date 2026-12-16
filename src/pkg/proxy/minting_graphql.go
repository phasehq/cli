package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/phasehq/cli/internal/agentapi"
)

// The secret guard on a GraphQL API.
//
// Every call to a GraphQL API is the same method to the same path; what it
// does is in its document. A guard rule names fields that hand back a new
// credential, and a request to the API's path is refused when it names one of
// them anywhere: as a mutation, as a field read off whatever a mutation
// returns, inside a fragment, under an alias. A field name cannot be escaped
// or computed in a GraphQL document, so it is always there as written.
//
// The document is not parsed. Each place a server may take one from is
// searched for the names as whole words: the query string, the body as sent,
// every string of the body read as JSON, and every name and value of it read
// as a form. A name in a comment or a string argument is refused too, which
// costs a caller nothing it needs.
//
// A request the proxy cannot read this way is refused, not passed: a body that
// is compressed, multipart, over the bound, in a charset other than UTF-8, or
// meant as JSON and not JSON as this proxy reads it, and one that asks the
// server to run a query it stored earlier ("persistedQuery"), since the
// document is then not in the request.
//
// A GraphQL API may also take operations over a WebSocket (Railway on its
// GraphQL path, GitLab on its cable path). A rule's pattern covers a
// WebSocket opened on it as well: every message the client sends is held
// until it is whole and searched the same way (GraphQLMessageBlocked), and
// the caller ends the WebSocket over one that is refused.

// A document is small, but its variables can carry a file's content.
const maximumGraphQLInspectionBytes = int64(GraphQLInspectionLimit)

// GraphQLInspectionLimit is the most of one request body or one WebSocket
// message the guard reads. A longer one is refused.
const GraphQLInspectionLimit = 8 << 20

// maximumNestedJSON is how many times a string of a JSON text is read as JSON
// again. ActionCable carries a subscription's query as JSON inside a string of
// its message; nothing known nests deeper than that.
const maximumNestedJSON = 3

// persistedQueryMember is how a client asks an Apollo server to run a query
// the server already holds, by its hash.
const persistedQueryMember = "persistedQuery"

// MintingInspectionError says why a request could not be inspected, in words
// for the caller. It is an ErrMintingInspectionUnavailable.
type MintingInspectionError struct {
	Reason string
}

func (e *MintingInspectionError) Error() string {
	return ErrMintingInspectionUnavailable.Error() + ": " + e.Reason
}

func (e *MintingInspectionError) Is(target error) bool {
	return target == ErrMintingInspectionUnavailable
}

func graphQLUninspectable(reason string) error {
	return &MintingInspectionError{Reason: reason}
}

// GraphQLGuardFields returns the fields the Connection's guard lists for a
// request to this URL, or nil when no GraphQL rule covers it.
func GraphQLGuardFields(connection agentapi.Connection, requestURL *url.URL) []agentapi.SecretGuardGraphQLField {
	if connection.SecretGuard == nil || requestURL == nil {
		return nil
	}
	return graphQLGuardFields(connection.SecretGuard.GraphQL, requestURL)
}

// A rule covers its path and everything under it. A GraphQL server is often
// mounted at a path and answers for whatever follows: Rails hands ActionCable
// every path under "/-/cable", and an Express route takes "/graphql/v2/x" for
// "/graphql".
func graphQLGuardFields(rules []agentapi.SecretGuardGraphQL, requestURL *url.URL) []agentapi.SecretGuardGraphQLField {
	var fields []agentapi.SecretGuardGraphQLField
	for _, rule := range rules {
		if guardPathPrefixMatch(rule.Pattern, requestURL) {
			fields = append(fields, rule.Fields...)
		}
	}
	return fields
}

// graphQLMintingBlocked applies the guard's GraphQL rules to a request. It may
// buffer a bounded body and always leaves req forwardable.
func graphQLMintingBlocked(req *http.Request, rules []agentapi.SecretGuardGraphQL) (*CredentialMintingBlock, error) {
	fields := graphQLGuardFields(rules, req.URL)
	if len(fields) == 0 {
		return nil, nil
	}
	texts, err := graphQLRequestTexts(req)
	if err != nil {
		return nil, err
	}
	return graphQLTextsBlocked(texts, fields)
}

// GraphQLMessageBlocked applies the fields to one whole message a client
// sends over a WebSocket opened on a guarded path. Every GraphQL protocol over
// a WebSocket sends JSON, so a message that is not JSON is refused as one the
// proxy cannot read. An error is a *MintingInspectionError.
func GraphQLMessageBlocked(message []byte, fields []agentapi.SecretGuardGraphQLField) (*CredentialMintingBlock, error) {
	if len(fields) == 0 || len(bytes.TrimSpace(message)) == 0 {
		return nil, nil
	}
	if len(message) > GraphQLInspectionLimit {
		return nil, graphQLUninspectable("it is too large. Send a smaller one.")
	}
	decoded, err := jsonTexts(message)
	if err != nil {
		return nil, graphQLUninspectable("it is not JSON that Phase can read.")
	}
	return graphQLTextsBlocked(append([]string{string(message)}, decoded...), fields)
}

func graphQLTextsBlocked(texts []string, fields []agentapi.SecretGuardGraphQLField) (*CredentialMintingBlock, error) {
	for _, text := range texts {
		for _, field := range fields {
			if containsGraphQLName(text, field.Name) {
				return &CredentialMintingBlock{Operation: field.Operation}, nil
			}
		}
	}
	for _, text := range texts {
		if containsGraphQLName(text, persistedQueryMember) {
			return nil, graphQLUninspectable("it asks the server to run a stored query, so the query is not in the request. Send the query itself.")
		}
	}
	return nil, nil
}

// graphQLRequestTexts returns every text of the request a server may read a
// GraphQL document from.
//
// A server chooses how to read a body, and not every one goes by the
// Content-Type the request claims, so the body is searched each way it can be
// read: as sent, as JSON and as a form. Only the reading the request claims
// has to succeed.
func graphQLRequestTexts(req *http.Request) ([]string, error) {
	texts, ok := appendFormTexts([]string{req.URL.RawQuery}, req.URL.RawQuery)
	if !ok {
		return nil, graphQLUninspectable("its query string could not be read.")
	}
	if !awsRequestHasBody(req) {
		return texts, nil
	}
	for _, encoding := range req.Header.Values("Content-Encoding") {
		if encoding = strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
			return nil, graphQLUninspectable("its body is compressed. Send it uncompressed.")
		}
	}
	// A Content-Type that does not parse may still give a server a media type
	// or a charset, and more than one may give it either.
	contentTypes := req.Header.Values("Content-Type")
	contentType := strings.TrimSpace(strings.Join(contentTypes, ","))
	mediaType, parameters, typeErr := mime.ParseMediaType(contentType)
	if len(contentTypes) > 1 || (typeErr != nil && contentType != "") {
		return nil, graphQLUninspectable("its Content-Type could not be read.")
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		return nil, graphQLUninspectable("a multipart body is not read. Send the query as JSON.")
	}
	// A server that honours another charset reads other text than these bytes
	// spell.
	if charset := parameters["charset"]; charset != "" && !strings.EqualFold(charset, "utf-8") && !strings.EqualFold(charset, "utf8") && !strings.EqualFold(charset, "us-ascii") {
		return nil, graphQLUninspectable("its body is not UTF-8. Send it as UTF-8.")
	}
	if req.ContentLength > maximumGraphQLInspectionBytes {
		return nil, graphQLUninspectable("its body is too large. Send a smaller one.")
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maximumGraphQLInspectionBytes+1))
	_ = req.Body.Close()
	if err != nil {
		return nil, graphQLUninspectable("its body could not be read.")
	}
	if int64(len(data)) > maximumGraphQLInspectionBytes {
		return nil, graphQLUninspectable("its body is too large. Send a smaller one.")
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	// A body sent with no length may turn out to hold nothing: the request is
	// its query string alone.
	if len(data) == 0 {
		return texts, nil
	}

	texts = append(texts, string(data))
	decoded, jsonErr := jsonTexts(data)
	texts = append(texts, decoded...)
	texts, formRead := appendFormTexts(texts, string(data))
	switch mediaType {
	case "application/graphql":
		// The body is the document.
	case "application/x-www-form-urlencoded":
		if !formRead {
			return nil, graphQLUninspectable("its form body could not be read.")
		}
	default:
		// Anything else a server would read as JSON, or not at all. A body
		// that is not JSON to this proxy may still be JSON to the server,
		// with a name spelled in escapes the search cannot see.
		if jsonErr != nil {
			return nil, graphQLUninspectable("its body is not JSON that Phase can read.")
		}
	}
	return texts, nil
}

// appendFormTexts adds every name and value of a query string or form body,
// decoded, and reports whether all of it could be decoded. Pairs are split at
// "&" and at ";", which some servers also take. A value may itself be JSON
// (the "extensions" of a GET request), so a value that reads as JSON adds its
// strings too.
func appendFormTexts(texts []string, encoded string) ([]string, bool) {
	complete := true
	for _, pair := range strings.FieldsFunc(encoded, func(separator rune) bool { return separator == '&' || separator == ';' }) {
		name, value, _ := strings.Cut(pair, "=")
		for _, part := range []string{name, value} {
			text, err := url.QueryUnescape(part)
			if err != nil {
				complete = false
				continue
			}
			texts = append(texts, text)
			// Only an object, an array or a string holds a string of its
			// own. A body is read this way whatever it is, and one made of
			// many short pieces is not handed to a JSON reader piece by piece.
			if !mayHoldJSONString(text) {
				continue
			}
			if nested, err := jsonTexts([]byte(text)); err == nil {
				texts = append(texts, nested...)
			}
		}
	}
	return texts, complete
}

// mayHoldJSONString reports whether text, read as JSON, could hold a string:
// whether it begins, after JSON's white space, as an object, an array or a
// string does.
func mayHoldJSONString(text string) bool {
	trimmed := strings.TrimLeft(text, " \t\r\n")
	return trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"')
}

// jsonTexts is jsonStrings, with every string that is itself a JSON object or
// array read the same way, a few levels down.
//
// A server reads such a nested text with a parser of its own, and not every
// one is as strict as this one: Ruby's takes comments, and GitLab reads a
// cable message's "identifier" with it. So a nested text is not trusted to
// parse here. Every string that holds a backslash is also added with its
// escapes read the loosest way, which spells out a name written in escapes
// whether or not the text around it could be parsed.
func jsonTexts(data []byte) ([]string, error) {
	found, err := jsonStrings(data)
	if err != nil {
		return nil, err
	}
	level := found
	for depth := 0; depth < maximumNestedJSON && len(level) > 0; depth++ {
		var next []string
		for _, text := range level {
			if strings.Contains(text, `\`) {
				next = append(next, looseJSONUnescape(text))
			}
			trimmed := strings.TrimLeft(text, " \t\r\n")
			if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
				continue
			}
			if nested, err := jsonStrings([]byte(text)); err == nil {
				next = append(next, nested...)
			}
		}
		found = append(found, next...)
		level = next
	}
	return found, nil
}

// looseJSONUnescape reads text as the inside of a JSON string, the way the
// loosest parser does: every escape is decoded, and a backslash before any
// other character is dropped, as Ruby's parser drops it.
func looseJSONUnescape(text string) string {
	var unescaped strings.Builder
	for index := 0; index < len(text); index++ {
		if text[index] != '\\' || index+1 == len(text) {
			unescaped.WriteByte(text[index])
			continue
		}
		index++
		switch text[index] {
		case 'b':
			unescaped.WriteByte('\b')
		case 'f':
			unescaped.WriteByte('\f')
		case 'n':
			unescaped.WriteByte('\n')
		case 'r':
			unescaped.WriteByte('\r')
		case 't':
			unescaped.WriteByte('\t')
		case 'u':
			unit, ok := hexUnit(text[index+1:])
			if !ok {
				unescaped.WriteByte('u')
				continue
			}
			index += 4
			character := rune(unit)
			if utf16.IsSurrogate(character) && strings.HasPrefix(text[index+1:], `\u`) {
				if low, ok := hexUnit(text[index+3:]); ok {
					if pair := utf16.DecodeRune(character, rune(low)); pair != unicode.ReplacementChar {
						character = pair
						index += 6
					}
				}
			}
			unescaped.WriteRune(character)
		default:
			unescaped.WriteByte(text[index])
		}
	}
	return unescaped.String()
}

// hexUnit reads the four hexadecimal digits that begin text.
func hexUnit(text string) (uint16, bool) {
	if len(text) < 4 {
		return 0, false
	}
	unit, err := strconv.ParseUint(text[:4], 16, 16)
	return uint16(unit), err == nil
}

// jsonStrings returns every string of a JSON text, member names included, with
// its escapes decoded. It reads the text as a stream, so each of two members
// with one name is returned, whichever the server would keep.
func jsonStrings(data []byte) ([]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var found []string
	values := 0
	depth := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch value := token.(type) {
		case json.Delim:
			if value == '{' || value == '[' {
				depth++
			} else {
				depth--
			}
		case string:
			found = append(found, value)
		}
		if depth == 0 {
			values++
		}
	}
	// One JSON text and nothing after it, as a server's parser wants.
	if values != 1 || depth != 0 {
		return nil, errors.New("not one JSON value")
	}
	return found, nil
}

// containsGraphQLName reports whether text holds name as a whole GraphQL name:
// not as part of a longer one.
func containsGraphQLName(text, name string) bool {
	for offset := 0; ; {
		index := strings.Index(text[offset:], name)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(name)
		before := start > 0 && agentapi.GraphQLNameByte(text[start-1])
		after := end < len(text) && agentapi.GraphQLNameByte(text[end])
		if !before && !after {
			return true
		}
		offset = start + 1
	}
}
