package censor

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A rule this version cannot apply refuses the whole file, with an error that
// names the rule (by its place when its id is no identifier) and why.
func TestARuleItCannotApplyRefusesTheFile(t *testing.T) {
	const known = "  - id: known\n    regex: '\\bknown_[a-z0-9]{20}\\b'\n"
	for name, c := range map[string]struct{ rule, want string }{
		"an unknown key":          {"  - id: later-field\n    regex: 'x{3}'\n    severity: high\n", `rule later-field: unknown key "severity"`},
		"an unknown action":       {"  - id: later-action\n    regex: 'x{3}'\n    action: quarantine\n", `rule later-action: unknown action "quarantine"`},
		"an uncompilable pattern": {"  - id: later-syntax\n    regex: '\\bsyntax_(?=[a-z])'\n", "rule later-syntax: error parsing regexp"},
		"a map for a number":      {"  - id: later-value\n    regex: 'x{3}'\n    score: {base: 60}\n", "rule later-value: yaml: unmarshal errors"},
		"a list for a string":     {"  - id: later-list\n    regex: ['x{3}', 'y{3}']\n", "rule later-list: yaml: unmarshal errors"},
		"a bad id":                {"  - id: Odd Id\n    regex: 'x{3}'\n", `rule #2: its id "Odd Id" is not`},
		"a bad label":             {"  - id: odd-label\n    regex: 'x{3}'\n    label: Odd Label\n", "rule odd-label: label must be"},
		"an unknown validator":    {"  - id: later-validator\n    regex: 'x{3}'\n    validator: luhn-2031\n", `rule later-validator: unknown validator "luhn-2031"`},
		"no keyword list":         {"  - id: by-keyword\n    keyword_value: true\n", "rule by-keyword: needs a keyword list"},
	} {
		rules, err := ParseRules([]byte("rules:\n" + known + c.rule))
		if err == nil {
			t.Errorf("%s: accepted with %d rules", name, rules.Len())
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to hold %q", name, err, c.want)
		}
	}
	// Only refuses an id the file never had.
	rules, err := ParseRules([]byte("rules:\n" + known))
	if err != nil {
		t.Fatal(err)
	}
	if limited, err := rules.Only("known"); err != nil || limited.Len() != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := rules.Only("known", "never-there"); err == nil {
		t.Fatal("an id the file never had was accepted")
	}
}

func TestARuleFileThatCannotBeUsedIsAnError(t *testing.T) {
	for name, file := range map[string]string{
		"not YAML":            "rules: [",
		"no rules":            "scoring:\n  keywords: [token]\n",
		"an empty list":       "rules: []\n",
		"a rule with no id":   "rules:\n  - id: a\n    regex: 'abc[0-9]{3}'\n  - regex: 'def[0-9]{3}'\n",
		"an id that is a map": "rules:\n  - id: {name: a}\n    regex: 'abc[0-9]{3}'\n",
		"a rule not a map":    "rules:\n  - just text\n",
		"an id twice":         "rules:\n  - id: a\n    regex: 'abc[0-9]{3}'\n  - id: a\n    regex: 'def[0-9]{3}'\n",
		"a bad ignore list":   "scoring:\n  ignore_patterns: ['abcd(']\nrules:\n  - id: a\n    regex: 'abc[0-9]{3}'\n",
		"scoring of a kind":   "scoring:\n  keyword_bonus: plenty\nrules:\n  - id: a\n    regex: 'abc[0-9]{3}'\n",
	} {
		if rules, err := ParseRules([]byte(file)); err == nil {
			t.Errorf("%s: accepted with %d rules", name, rules.Len())
		}
	}
	// The names validators had before still load.
	rules, err := ParseRules([]byte("rules:\n  - id: a\n    regex: '\\bgh[pousr]_[A-Za-z0-9]{36}\\b'\n    validator: github-checksum\n  - id: b\n    regex: '\\bAKIA[0-9A-Z]{16}\\b'\n    validator: aws-key-id\n"))
	if err != nil || rules.Len() != 2 {
		t.Fatalf("%v", err)
	}
}

// A regex that does not begin with a literal still works as it did: over the
// whole text, and only on text that holds one of its hints.
func TestHintedRulesStillScanTheWholeText(t *testing.T) {
	rules, err := ParseRules([]byte(`
rules:
  - id: digits-then-colon
    regex: '\b[0-9]{6}:[a-f0-9]{12}\b'
    hints: [':']
  - id: no-hints
    regex: '[A-Z]{3}-[0-9]{9}-[A-Z]{3}'
  - id: one-byte-prefix
    prefix: Q
    charset: A-Za-z0-9
    length: 12
`))
	if err != nil || len(rules.unanchored) != 3 || rules.literals != nil {
		t.Fatalf("%v: %d rules scan the whole text", err, len(rules.unanchored))
	}
	ix, err := NewIndex(newKey(t), IndexOptions{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := ix.Redact([]byte("a 123456:0a1b2c3d4e5f b ABC-123456789-XYZ c Q1a2B3c4D5e6F d"))
	if string(out) != "a ph:digits_then_colon:1 b ph:no_hints:1 c ph:one_byte_prefix:1 d" {
		t.Fatalf("%s", out)
	}
	// Beside rules that are anchored, and with a keyword rule, in one set.
	mixed, err := ParseRules([]byte(`
scoring:
  keywords: [token]
  keyword_bonus: 30
rules:
  - id: anchored
    regex: '\bzz_[0-9]{6}\b'
  - id: digits-then-colon
    regex: '\b[0-9]{6}:[a-f0-9]{12}\b'
    hints: [':']
  - id: by-keyword
    keyword_value: true
`))
	if err != nil || len(mixed.unanchored) != 1 || mixed.literals == nil {
		t.Fatalf("%v", err)
	}
	out, _ = ix.RedactWith([]byte("zz_123456 123456:0a1b2c3d4e5f token=Zq8Lm2Zr6Tx4Nb9Wc1Ke7 zz_12345"), ScanOptions{Rules: mixed})
	if string(out) != "ph:anchored:1 ph:digits_then_colon:1 token=ph:by_keyword:1 zz_12345" {
		t.Fatalf("%s", out)
	}
}

// A rule file must not be able to switch protection off without an error or a
// report: each of these is the shipped file with one thing wrong.
func TestARuleFileCannotQuietlySwitchProtectionOff(t *testing.T) {
	// A Windows checkout may hold the file with CRLF line endings.
	shipped := strings.ReplaceAll(string(defaultRules), "\r\n", "\n")
	change := func(old, new string) []byte {
		t.Helper()
		if strings.Count(shipped, old) != 1 {
			t.Fatalf("the shipped file holds %q %d times", old, strings.Count(shipped, old))
		}
		return []byte(strings.Replace(shipped, old, new, 1))
	}
	classic, hugging := checksummed(t, "ghp_"), fresh(t, func() string { return "hf" + "_" + randomString(t, asciiLetters, 34) })
	password := opaque(t, 24)
	text := "clone with " + classic + "\npassword=" + password + "\nlogin with " + hugging + "\n"
	scan := func(rules *Rules) string {
		t.Helper()
		ix, err := NewIndex(newKey(t), IndexOptions{Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		out, _ := ix.Redact([]byte(text))
		return string(out)
	}
	if out := scan(DefaultRules()); out != "clone with ph:github_token:1\npassword=ph:keyword_secret:1\nlogin with ph:huggingface_token:1\n" {
		t.Fatalf("the shipped file: %s", out)
	}

	// An ignore entry that is in every value does not drop every candidate.
	for name, file := range map[string][]byte{
		"an empty ignore substring":       change("    - changeme\n", "    - changeme\n    - ''\n"),
		"an ignore substring of a letter": change("    - changeme\n", "    - changeme\n    - e\n"),
		"one of three bytes":              change("    - changeme\n", "    - changeme\n    - abc\n"),
		"an empty ignore value":           change("    - ASIAIOSFODNN7EXAMPLE\n", "    - ASIAIOSFODNN7EXAMPLE\n    - ''\n"),
		"an empty ignore pattern":         change("  ignore_patterns:\n", "  ignore_patterns:\n    - ''\n"),
		"an ignore pattern for anything":  change("  ignore_patterns:\n", "  ignore_patterns:\n    - '(?s).*'\n"),
		"one that may match nothing":      change("  ignore_patterns:\n", "  ignore_patterns:\n    - '^(?:example)?$'\n"),
	} {
		if rules, err := ParseRules(file); err == nil {
			t.Errorf("%s: accepted, and the text became %q", name, scan(rules))
		} else if !strings.Contains(err.Error(), "ignore") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseRules(change("    - changeme\n", "    - changeme\n    - abcd\n")); err != nil {
		t.Errorf("an ignore substring of four bytes: %v", err)
	}
	// A stray dash is no entry at all.
	if rules, err := ParseRules(change("    - changeme\n", "    - changeme\n    -\n")); err != nil || scan(rules) != scan(DefaultRules()) {
		t.Errorf("a stray dash in the list: %v", err)
	}

	// A file without the scoring numbers takes the shipped file's, so its
	// keyword rule still fires.
	numbers := regexp.MustCompile(`(?m)^  (keyword_window|keyword_bonus|validator_bonus|ignore_penalty|shape_penalty): \d+\n`)
	if len(numbers.FindAllString(shipped, -1)) != 5 {
		t.Fatal("the shipped file does not set its five scoring numbers")
	}
	bare, err := ParseRules([]byte(numbers.ReplaceAllString(shipped, "")))
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultRules().scoring
	if got := bare.scoring; got.KeywordWindow != want.KeywordWindow || got.KeywordBonus != want.KeywordBonus || got.ValidatorBonus != want.ValidatorBonus ||
		got.IgnorePenalty != want.IgnorePenalty || got.ShapePenalty != want.ShapePenalty {
		t.Fatalf("a file with no numbers scores with %+v", got)
	}
	if want.KeywordWindow != defaultKeywordWindow || want.KeywordBonus != defaultKeywordBonus || want.ValidatorBonus != defaultValidatorBonus ||
		want.IgnorePenalty != defaultIgnorePenalty || want.ShapePenalty != defaultShapePenalty {
		t.Fatalf("the defaults are not the shipped file's numbers: %+v", want)
	}
	if out := scan(bare); out != scan(DefaultRules()) {
		t.Fatalf("a file with no numbers: %s", out)
	}
	// A number the file does give is the file's, nought included.
	zero, err := ParseRules(change("  keyword_bonus: 30\n", "  keyword_bonus: 0\n"))
	if err != nil || zero.scoring.KeywordBonus != 0 || strings.Contains(scan(zero), "ph:keyword_secret") {
		t.Fatalf("keyword_bonus: 0 was not kept: %v", err)
	}

	// A validator this version does not know, or a misspelt key, refuses the
	// file and names the rule.
	for _, c := range []struct {
		file []byte
		want string
	}{
		{change("validator: github_crc32", "validator: github_crc32_v2"), `rule github-classic-token: unknown validator "github_crc32_v2"`},
		{change("    regex: '\\bhf_[A-Za-z]{34}\\b'\n    min_entropy: 3.0", "    regex: '\\bhf_[A-Za-z]{34}\\b'\n    min_entorpy: 3.0"), `rule huggingface-token: unknown key "min_entorpy"`},
	} {
		if _, err := ParseRules(c.file); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v, want it to hold %q", err, c.want)
		}
	}

	// An id is a plain identifier, or the file is refused naming the rule by
	// its place, and the error prints.
	printable := regexp.MustCompile(`^[ -~]+$`)
	if _, err := ParseRules([]byte("rules:\n  - id: ok\n    regex: 'def[0-9]{3}'\n  - id: \"x\\e[31mRED\\n\\tinjected line\"\n    regex: 'abc[0-9]{3}'\n")); err == nil ||
		!strings.HasPrefix(err.Error(), "rule #2: ") || !printable.MatchString(err.Error()) {
		t.Errorf("a hostile id: %q", err)
	}
	if _, err := ParseRules([]byte("rules:\n  - id: \"a\\e[31m\"\n    regex: 'abc'\n  - id: \"a\\e[31m\"\n    regex: 'def'\n")); err == nil || !printable.MatchString(err.Error()) {
		t.Errorf("an id twice: %q", err)
	}
	for _, id := range []string{"a", "0", "a-b", "a1", "1a", strings.Repeat("a", 64), "github-classic-token"} {
		if _, err := ParseRules([]byte("rules:\n  - id: " + id + "\n    regex: 'abc[0-9]{3}'\n")); err != nil {
			t.Errorf("the id %s was refused: %v", id, err)
		}
	}
	for _, id := range []string{"A", "a_b", "a.b", "a b", "-a", "é", strings.Repeat("a", 65)} {
		if _, err := ParseRules([]byte("rules:\n  - id: ok\n    regex: 'def[0-9]{3}'\n  - id: \"" + id + "\"\n    regex: 'abc[0-9]{3}'\n")); err == nil || !strings.HasPrefix(err.Error(), "rule #2: its id") {
			t.Errorf("the id %q: %v", id, err)
		}
	}
}

// ruleFileOf writes a file of n rules, each with a pattern of its own.
func ruleFileOf(n int, pattern func(i int) string) []byte {
	var file strings.Builder
	file.WriteString("rules:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&file, "  - id: r%d\n    regex: '%s'\n", i, pattern(i))
	}
	return []byte(file.String())
}

// What a file can make a scan cost is bounded: 512 rules, and 64 beginnings a
// rule in the table every position of the text is looked up in.
func TestARuleFileIsBounded(t *testing.T) {
	distinct := func(i int) string { return fmt.Sprintf(`tok%d_[0-9]{4}`, i) }
	if rules, err := ParseRules(ruleFileOf(maxRules, distinct)); err != nil || rules.Len() != maxRules {
		t.Fatalf("%d rules: %v", maxRules, err)
	}
	if _, err := ParseRules(ruleFileOf(maxRules+1, distinct)); err == nil || !strings.Contains(err.Error(), "more than 512") {
		t.Fatalf("%d rules: %v", maxRules+1, err)
	}

	// A rule that can begin in more ways than the table takes is still applied,
	// from fewer and shorter beginnings or over the whole text.
	random := rand.New(rand.NewSource(512))
	var words []string
	for len(words) < 300 {
		words = append(words, fmt.Sprintf("%c%c%c%c", 'a'+random.Intn(26), 'a'+random.Intn(26), 'a'+random.Intn(26), 'a'+random.Intn(26)))
	}
	rules, err := ParseRules([]byte("rules:\n  - id: wide\n    regex: '\\b(?:" + strings.Join(words, "|") + ")_[0-9]{6}\\b'\n  - id: other\n    regex: '\\bzz_[0-9]{6}\\b'\n"))
	if err != nil || rules.Len() != 2 {
		t.Fatalf("%v", err)
	}
	for _, rule := range rules.list {
		if len(rule.starts) > maxStartLiterals {
			t.Errorf("%s has %d beginnings in the table", rule.ID, len(rule.starts))
		}
	}
	ix, err := NewIndex(newKey(t), IndexOptions{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := ix.Redact([]byte("a " + words[0] + "_123456 b " + words[299] + "_654321 c zz_111111")); string(out) != "a ph:wide:1 b ph:wide:2 c ph:other:1" {
		t.Fatalf("%s", out)
	}

	// The worst a file can do: every rule beginning the same way, and text that
	// begins all of them at every other byte.
	limit := 2 * time.Second
	if raceEnabled {
		limit *= 10
	}
	shared, err := ParseRules(ruleFileOf(maxRules, func(i int) string { return fmt.Sprintf(`ab[c-d]%dz`, i) }))
	if err != nil || len(shared.unanchored) != 0 {
		t.Fatalf("%v", err)
	}
	ix, err = NewIndex(newKey(t), IndexOptions{Rules: shared})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(strings.Repeat("abc", (100<<10)/3) + " abc7z")
	started := time.Now()
	out, _ := ix.Redact(body)
	elapsed := time.Since(started)
	t.Logf("%d rules with one beginning over %d KB: %v", maxRules, len(body)>>10, elapsed)
	if !strings.HasSuffix(string(out), " ph:r7:1") {
		t.Fatalf("the rule in the crowd was not applied")
	}
	if elapsed > limit {
		t.Fatalf("scanning took %v, over %v", elapsed, limit)
	}
}

// TestDamagedRuleFilesAreRefusedOrUsable: the shipped rule file, damaged in
// every way a file gets damaged and with odd values swapped in, is either
// refused or gives rules that scan, and neither takes long: ParseRules never
// panics on what it is given.
func TestDamagedRuleFilesAreRefusedOrUsable(t *testing.T) {
	rounds := 600
	if raceEnabled || testing.Short() {
		rounds = 120
	}
	lines := strings.Split(string(defaultRules), "\n")
	random := rand.New(rand.NewSource(20261119))
	odd := []string{"", "~", "null", "[]", "{}", "[a, b]", "{a: 1}", "-1", "0", "99999999999999999999", "1e99", ".nan", ".inf", "true", "!!binary aGVsbG8=", "'('", "'[a-'",
		`'\b(?P<secret>)x'`, `'x*'`, `'(?i)k'`, `'\x{FFFD}ab'`, `'(?:a|b|)cd'`, `'[\x{10000}-\x{10FFFF}]ab'`, `'\x{D7FF}\x{E000}'`, `'(?s).{0,1000}'`, `'a{1000}b{1000}c{1000}'`,
		"&a x", "*a", "'K\u017f'", `'\pL{3}'`, `'(?U)ab+?'`, `"\xff\xfe"`, "'  '", "[public, '']", "<<: *a", "? [a, b]\n      : c", "'\x1b[31m'", "[[[[[[[[", "a: b: c"}
	sample := []byte("export GITHUB_TOKEN=" + checksummed(t, "ghp_") + " password=" + opaque(t, 24) + " AccountKey=" + randomString(t, base64Std, 86) + "==; " +
		"K\u017f\xff x*x secret-token:" + opaque(t, 30) + "\n-----BEGIN PRIVATE KEY-----\nabc\nph:secret:a %3Dhvs." + randomString(t, alnum, 130) + "\n")
	parsed, refused := 0, 0
	slowest := time.Duration(0)
	for round := 0; round < rounds; round++ {
		mutated := append([]string(nil), lines...)
		for n := 1 + random.Intn(4); n > 0; n-- {
			i := random.Intn(len(mutated))
			switch random.Intn(8) {
			case 0: // drop a line
				mutated = append(mutated[:i], mutated[i+1:]...)
			case 1: // repeat a line somewhere else
				j := random.Intn(len(mutated))
				mutated = append(mutated[:j], append([]string{mutated[i]}, mutated[j:]...)...)
			case 2: // an odd value for a field
				if colon := strings.Index(mutated[i], ": "); colon > 0 {
					mutated[i] = mutated[i][:colon+2] + odd[random.Intn(len(odd))]
				}
			case 3: // change the indent
				mutated[i] = strings.Repeat(" ", random.Intn(7)) + strings.TrimLeft(mutated[i], " ")
			case 4: // cut the line short
				mutated[i] = mutated[i][:random.Intn(len(mutated[i])+1)]
			case 5: // flip a bit
				if len(mutated[i]) > 0 {
					b := []byte(mutated[i])
					b[random.Intn(len(b))] ^= byte(1 << random.Intn(8))
					mutated[i] = string(b)
				}
			case 6: // cut the file short
				if random.Intn(6) == 0 {
					mutated = mutated[:i]
				}
			case 7: // an odd item in a list
				if strings.HasPrefix(strings.TrimLeft(mutated[i], " "), "- ") {
					mutated[i] = mutated[i][:strings.Index(mutated[i], "- ")+2] + odd[random.Intn(len(odd))]
				}
			}
			if len(mutated) == 0 {
				mutated = []string{"rules:"}
			}
		}
		started := time.Now()
		rules, err := ParseRules([]byte(strings.Join(mutated, "\n")))
		slowest = max(slowest, time.Since(started))
		if err != nil {
			refused++
			continue
		}
		parsed++
		if rules.Len() == 0 {
			t.Fatal("a file with no rule was accepted")
		}
		ix, err := NewIndex(newKey(t), IndexOptions{Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		out, _ := ix.Redact(sample)
		if again, _ := ix.Redact(out); string(again) != string(out) {
			t.Fatalf("a second pass changed the text under a damaged file:\n%s\n%s", out, again)
		}
		ix.Find(sample)
	}
	t.Logf("%d files parsed and scanned, %d refused, the slowest to parse %v", parsed, refused, slowest)
	if parsed < rounds/5 || refused < rounds/20 {
		t.Fatalf("the damage is not of both kinds: %d parsed, %d refused", parsed, refused)
	}
	limit := 500 * time.Millisecond
	if raceEnabled {
		limit *= 10
	}
	if slowest > limit {
		t.Fatalf("a file took %v to parse", slowest)
	}

	// Parsing costs in proportion to the file: twice the rules, about twice
	// the time, with patterns as large as the regexp package lets one be.
	costly := func(n int) time.Duration {
		file := ruleFileOf(n, func(i int) string { return fmt.Sprintf(`zz%d(?:[a-z]{1000}[0-9]{1000}){0,1}[a-f]{1000}`, i) })
		best := time.Hour
		for i := 0; i < 3; i++ {
			started := time.Now()
			if rules, err := ParseRules(file); err != nil || rules.Len() != n {
				t.Fatalf("%v", err)
			}
			best = min(best, time.Since(started))
		}
		return best
	}
	small, large := costly(32), costly(128)
	t.Logf("32 large rules parse in %v, 128 in %v", small, large)
	if large > 8*small+50*time.Millisecond {
		t.Fatalf("four times the rules took %v, against %v", large, small)
	}
}
