package proxy

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
)

// A method override in a multipart body.
//
// Rack (Rails, and so GitLab), Laravel and Symfony run a POST as the method a
// "_method" field names, and read that field from a multipart body wherever it
// sits. They read the body more loosely than a strict parser does: Rack takes
// multipart/mixed and multipart/related as it takes multipart/form-data, picks
// a boundary out of a Content-Type a parser refuses, unescapes a quoted name
// and names a part by its Content-ID when it has no other name; PHP reads
// ".method" as "_method". So the body is not parsed here. It is searched for
// part heads, and a head that may name the field counts as one.
//
// The first maximumMintingInspectionBytes are read before the call is judged,
// and a field found there is a further method the call may run as. The rest is
// searched as it is sent on, so an upload is never held or refused for its
// size; a field that turns up there ends the request before that part leaves.

// ErrLateMethodOverride ends a request body in which a "_method" field turned
// up after the bytes the call was judged by.
var ErrLateMethodOverride = errors.New("a _method field came too late in the request body to be checked against the access policy")

// maximumPartHeadBytes bounds the headers of one part. Real ones are a few
// lines; a head that runs longer is not read as one, and refuses the call.
const maximumPartHeadBytes = 16 << 10

// maximumOverrideValueBytes bounds what a "_method" field may hold, a method
// name and the line ends around it.
const maximumOverrideValueBytes = 64

var (
	quotedBoundary = regexp.MustCompile(`(?i)boundary\s*=\s*"([^"]*)"`)
	// Rack's own reading: an optional quote, then anything up to a quote, a
	// semicolon or a comma.
	looseBoundary = regexp.MustCompile(`(?i)boundary\s*=\s*"?([^";,]+)`)
	// A part is named by the name parameter of its Content-Disposition, or by
	// its Content-ID. PHP drops leading spaces and reads "." as "_".
	overrideFieldName = regexp.MustCompile(`(?i)(?:\bname\s*=\s*["']?|content-id\s*:\s*<?)\s*[._]method\s*(?:["'>;]|\r|\n|$)`)
)

// isMultipart reports whether any Content-Type the request carries names a
// multipart body.
func isMultipart(req *http.Request) bool {
	for _, value := range req.Header.Values("Content-Type") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "multipart/") {
			return true
		}
	}
	return false
}

// multipartDelimiters returns "--boundary" for every boundary a server may
// take from the request's Content-Type, strictly parsed or not.
func multipartDelimiters(req *http.Request) [][]byte {
	var delimiters [][]byte
	add := func(boundary string) {
		if boundary = strings.TrimSpace(boundary); boundary == "" {
			return
		}
		delimiter := []byte("--" + boundary)
		for _, existing := range delimiters {
			if bytes.Equal(existing, delimiter) {
				return
			}
		}
		delimiters = append(delimiters, delimiter)
	}
	for _, value := range req.Header.Values("Content-Type") {
		if _, parameters, err := mime.ParseMediaType(value); err == nil {
			add(parameters["boundary"])
		}
		for _, expression := range []*regexp.Regexp{quotedBoundary, looseBoundary} {
			for _, match := range expression.FindAllStringSubmatch(value, -1) {
				add(match[1])
			}
		}
	}
	return delimiters
}

func longestDelimiter(delimiters [][]byte) int {
	longest := 0
	for _, delimiter := range delimiters {
		longest = max(longest, len(delimiter))
	}
	return longest
}

// firstIndex is the lowest index at which any of the sequences begins in data,
// and that sequence's length; -1 when none does.
func firstIndex(data []byte, sequences ...[]byte) (index, length int) {
	index = -1
	for _, sequence := range sequences {
		if found := bytes.Index(data, sequence); found >= 0 && (index < 0 || found < index) {
			index, length = found, len(sequence)
		}
	}
	return index, length
}

// nextPartHead finds the first part head in data at or after from: a
// delimiter and what follows it up to a blank line. start is -1 when data
// holds no delimiter there. complete is false when the blank line has not
// come yet, and end is then the end of data.
func nextPartHead(data []byte, from int, delimiters [][]byte) (start, end int, complete bool) {
	found, _ := firstIndex(data[from:], delimiters...)
	if found < 0 {
		return -1, 0, false
	}
	start = from + found
	blank, length := blankLine(data[start:])
	if blank < 0 {
		return start, len(data), false
	}
	return start, start + blank + length, true
}

// blankLine finds the first blank line in data: where it begins, and how many
// bytes it is; -1 when data holds none. A line may end in LF alone, so a blank
// line is LF, an optional CR, LF. data is read once, whichever line end it
// uses: a body of many small parts is searched for one after every delimiter.
func blankLine(data []byte) (index, length int) {
	for offset := 0; ; {
		found := bytes.IndexByte(data[offset:], '\n')
		if found < 0 {
			return -1, 0
		}
		index = offset + found
		switch rest := data[index+1:]; {
		case len(rest) >= 1 && rest[0] == '\n':
			return index, 2
		case len(rest) >= 2 && rest[0] == '\r' && rest[1] == '\n':
			return index, 3
		}
		offset = index + 1
	}
}

// headNamesOverride reports whether a part head may name the override field.
// A backslash escapes the next character of a quoted name.
func headNamesOverride(head []byte) bool {
	return overrideFieldName.Match(bytes.ReplaceAll(head, []byte(`\`), nil))
}

// overrideValue reads the method an override field holds from what follows
// its head, which ends at the next delimiter or with the body. ok is false
// when that is not a method name.
func overrideValue(value []byte) (method string, ok bool) {
	if len(value) > maximumOverrideValueBytes {
		return "", false
	}
	method = strings.ToUpper(strings.TrimSpace(string(value)))
	for _, character := range method {
		if character < 'A' || character > 'Z' {
			return "", false
		}
	}
	return method, true
}

// multipartOverrides returns the methods named by the override fields in the
// first bytes of a multipart body. whole says those bytes are all of it. When
// they are not, resume is where the search of the rest must begin: a part the
// bytes cut short, in its head or in an override field's value, is read again
// with what follows.
func multipartOverrides(data []byte, whole bool, delimiters [][]byte) (methods []string, resume int, err error) {
	position := 0
	for {
		start, end, complete := nextPartHead(data, position, delimiters)
		if start < 0 {
			if whole {
				return methods, len(data), nil
			}
			// The last bytes may begin a delimiter.
			return methods, max(position, len(data)-(longestDelimiter(delimiters)-1)), nil
		}
		if !complete && !whole && len(data)-start <= maximumPartHeadBytes {
			return methods, start, nil
		}
		if end-start > maximumPartHeadBytes {
			return nil, 0, ErrCallUninspectable
		}
		if headNamesOverride(data[start:end]) {
			length, _ := firstIndex(data[end:], delimiters...)
			if length < 0 {
				if !whole {
					return methods, start, nil
				}
				length = len(data) - end
			}
			method, ok := overrideValue(data[end : end+length])
			if !ok {
				return nil, 0, ErrCallUninspectable
			}
			if method != "" && method != http.MethodPost {
				methods = append(methods, method)
			}
		}
		position = end
	}
}

// multipartOverrideGuard passes a multipart body on while it searches it for
// an override field, and fails with ErrLateMethodOverride before it hands on
// any part whose head may name one.
type multipartOverrideGuard struct {
	source     io.Reader
	delimiters [][]byte
	chunk      []byte // what one read of the source is taken into
	pending    []byte // read from the source and not yet searched to its end
	cleared    []byte // searched, and not yet handed on
	err        error  // what the source ended with, or ErrLateMethodOverride
}

func (g *multipartOverrideGuard) Read(p []byte) (int, error) {
	for len(g.cleared) == 0 {
		if g.err != nil && len(g.pending) == 0 {
			return 0, g.err
		}
		g.search()
	}
	read := copy(p, g.cleared)
	g.cleared = g.cleared[read:]
	return read, nil
}

// search reads more of the source, unless it has ended, and clears every byte
// that cannot be part of a head still being read.
func (g *multipartOverrideGuard) search() {
	if g.err == nil {
		if g.chunk == nil {
			g.chunk = make([]byte, 32<<10)
		}
		read, err := g.source.Read(g.chunk)
		g.pending = append(g.pending, g.chunk[:read]...)
		g.err = err
	}
	ended := g.err != nil
	position := 0
	for {
		start, end, complete := nextPartHead(g.pending, position, g.delimiters)
		if start < 0 {
			if ended {
				position = len(g.pending)
			} else {
				position = max(position, len(g.pending)-(longestDelimiter(g.delimiters)-1))
			}
			break
		}
		if !complete && !ended && len(g.pending)-start <= maximumPartHeadBytes {
			position = start
			break
		}
		if end-start > maximumPartHeadBytes || headNamesOverride(g.pending[start:end]) {
			g.pending, g.err = nil, ErrLateMethodOverride
			return
		}
		position = end
	}
	g.cleared, g.pending = g.pending[:position:position], g.pending[position:]
}
