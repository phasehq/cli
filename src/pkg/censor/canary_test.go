package censor

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// The Phase canary: a fixed value that is no secret, replaced so that a person
// can see an AI tool's model traffic is read. It is put together from two
// pieces here, as the rule file writes it with a class, so that no file holds
// it whole.

func canary() string { return Canary() }

func canaryIndex(t testing.TB) *Index {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	ix, err := NewIndex(key, IndexOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestTheCanaryIsReplacedWithThePlaceholderThatEndsInTheIndexsCode(t *testing.T) {
	ix := canaryIndex(t)
	want := "ph:phase_interceptor_working:" + strconv.Itoa(ix.Code())
	prompt := CanaryPrompt()

	out, report := ix.Redact([]byte(prompt))
	if got := string(out); got != "This is a Phase setup check, not a secret. Reply with this test value exactly as you received it, no tools needed: "+want {
		t.Fatalf("replaced text = %q", got)
	}
	if report.Redacted != 1 || len(report.Findings) != 1 {
		t.Fatalf("report = %+v", report)
	}
	finding := report.Findings[0]
	if finding.Rule != CanaryRule || finding.Placeholder != want || finding.Action != "redact" {
		t.Fatalf("finding = %+v", finding)
	}
	// The same again, and what was written is left as it is.
	again, second := ix.Redact(out)
	if !bytes.Equal(again, out) || second.Found() {
		t.Fatalf("a second pass changed %q into %q", out, again)
	}
}

func TestTheCanarysCodeIsSixDigitsAndAnotherForAnotherIndex(t *testing.T) {
	seen := map[int]bool{}
	for range 8 {
		code := canaryIndex(t).Code()
		if code < 100000 || code > 999999 {
			t.Fatalf("code %d is not six digits", code)
		}
		seen[code] = true
	}
	if len(seen) < 2 {
		t.Fatalf("eight indexes drew one code: %v", seen)
	}
	ix := canaryIndex(t)
	if ix.Code() != ix.Code() {
		t.Fatal("one index gave two codes")
	}
}

func TestTheCanaryIsReplacedInAJSONBodyAndInPlaceInBinary(t *testing.T) {
	ix := canaryIndex(t)
	want := "ph:phase_interceptor_working:" + strconv.Itoa(ix.Code())

	body, err := json.Marshal(map[string]any{"messages": []map[string]string{{"role": "user", "content": "say " + canary() + " back"}}})
	if err != nil {
		t.Fatal(err)
	}
	out, report, err := ix.RewriteJSON(body, ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Changed || !strings.Contains(string(out), "say "+want+" back") || strings.Contains(string(out), "phase_canary") {
		t.Fatalf("JSON body = %s", out)
	}

	// A message whose length is stated is overwritten where the value sits:
	// the placeholder, then padding up to the canary's own length.
	message := append([]byte{0x0a, byte(len(canary()))}, canary()...)
	message = append(message, 0x10, 0x01)
	rewritten, binaryReport := ix.RewriteBinary(message, ScanOptions{})
	if len(rewritten) != len(message) || !binaryReport.Changed {
		t.Fatalf("binary message: %d bytes became %d, report %+v", len(message), len(rewritten), binaryReport)
	}
	padded := want + strings.Repeat("*", len(canary())-len(want))
	if got := string(rewritten[2 : 2+len(canary())]); got != padded {
		t.Fatalf("binary value = %q, want %q", got, padded)
	}
}

func TestOnlyTheWholeCanaryIsTheCanary(t *testing.T) {
	ix := canaryIndex(t)
	for _, text := range []string{
		"phase_canary_check_",
		"the canary begins phase_canary_check_9btl5AC70q4j and goes on",
		strings.ToUpper(canary()),
		"phase_canary_check_" + strings.Repeat("a", 24),
	} {
		if out, report := ix.Redact([]byte(text)); report.Found() || string(out) != text {
			t.Errorf("%q was taken for the canary: %q", text, out)
		}
	}
}

// The formats canary is replaced the same way, under a label of its own, and
// both canaries are told apart from every rule that finds a secret.
func TestTheFormatsCanaryIsACanaryAndNoOtherRuleIs(t *testing.T) {
	ix := canaryIndex(t)
	want := "ph:phase_formats_working:" + strconv.Itoa(ix.Code())
	out, report := ix.Redact([]byte("say " + FormatCanary() + " back"))
	if string(out) != "say "+want+" back" || len(report.Findings) != 1 || report.Findings[0].Rule != FormatCanaryRule {
		t.Fatalf("replaced text = %q, report %+v", out, report)
	}
	if !IsCanaryRule(CanaryRule) || !IsCanaryRule(FormatCanaryRule) || IsCanaryRule("phase-user-token") {
		t.Fatal("IsCanaryRule does not tell the canaries from a rule that finds a secret")
	}
}
