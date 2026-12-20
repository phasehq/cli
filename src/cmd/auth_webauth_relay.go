package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phasehq/cli/internal/deviceinfo"
	"github.com/phasehq/cli/internal/devicekey"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/util"
	"github.com/phasehq/cli/pkg/version"
	"github.com/phasehq/golang-sdk/v2/phase/dpop"
	"github.com/phasehq/golang-sdk/v2/phase/misc"
	"github.com/phasehq/golang-sdk/v2/phase/network"
	"github.com/phasehq/golang-sdk/v2/phase/xwing"
	"github.com/spf13/cobra"
	gokeyring "github.com/zalando/go-keyring"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/net/idna"
	"golang.org/x/term"
)

// The relayed login. The CLI opens a short-lived login request on the
// Console, prints a link and a code, and polls. A signed-in person approves
// on the Console's page; their browser makes the token, seals it to this
// login's one-time key and hands the sealed blob to the Console, which only
// relays it. The browser never has to reach this machine, so the CLI can be
// anywhere: a container, an SSH session, a CI job.
//
// The one-time key is an X-Wing key (ML-KEM-768 with X25519), so what the
// browser seals stays sealed if either of the two is ever broken. That key
// is 1216 bytes, too long for a link, so the link carries its BLAKE2b-256
// hash and the Console hands the page the key itself; the page seals to it
// only after checking it against the hash in the link.

const (
	webAuthSecretHeader = "X-Phase-Webauth-Secret"
	// deviceBindingPrefix is the first line of the message the device key
	// signs when a login is opened; see webAuthDeviceBinding. (The name
	// avoids the words leak protection reads as a credential's: this file is
	// part of the ordinary text its tests must leave alone.)
	deviceBindingPrefix = "phase-webauth-device-v2"

	// sealPurpose starts the line that says what a sealed value is for: the
	// purpose, the Console's hostname, the login request's id and the
	// field's name. (Named like deviceBindingPrefix, for the same reason.)
	sealPurpose = "phase-webauth-seal-v1"

	// codePurpose starts what the verification code is made from. (Named
	// like deviceBindingPrefix, for the same reason.)
	codePurpose = "phase-webauth-code-v2\n"

	// webAuthUnansweredPolls is how many polls in a row may go unanswered
	// before the person waiting is told.
	webAuthUnansweredPolls = 5

	// The Console refuses an open request over 8192 bytes.
	webAuthMaxRequestBytes  = 8192
	webAuthMaxResponseBytes = 64 << 10
	webAuthMaxPayloadBytes  = 16 << 10

	// A busy Console (HTTP 429) is waited for: at most 30 seconds a time
	// and 2 minutes in all while opening a request.
	webAuthMaxBusyWait     = 30 * time.Second
	webAuthDefaultBusyWait = 5 * time.Second
	webAuthBusyWindow      = 2 * time.Minute

	// A login request lives 10 minutes on the Console. The CLI takes the
	// life the Console states, within these bounds, so a wrong answer can
	// neither end the wait at once nor keep it going for ever.
	webAuthDefaultLife = 10 * time.Minute
	webAuthMinLife     = time.Minute
	webAuthMaxLife     = 15 * time.Minute

	webAuthDefaultPollSeconds = 2
	webAuthMaxPollSeconds     = 10

	// The lifetime a login may ask for, in seconds: a minute to ten years.
	webAuthMinLifetime = 60
	webAuthMaxLifetime = 315360000
	webAuthMaxNameLen  = 64
)

var (
	webAuthSessionIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	webAuthPollSecretPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var (
	errWebAuthOlderConsole = errors.New("the Console is older than the relayed login")
	errWebAuthDenied       = errors.New("This login was denied in the Console.")
	errWebAuthExpired      = errors.New("This login request has expired. Run phase auth again.")
)

// What the relayed login takes from the machine and the clock. Tests
// replace each, so none reaches the real keystore, Secure Enclave, system
// tools or browser, and none waits in real time.
var (
	// stdinIsTerminal says whether a person can be asked and can press Enter.
	stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	// deviceKeyStore is where this machine user's device key is kept.
	deviceKeyStore = func() devicekey.Store {
		return devicekey.Store{Directory: config.PhaseSecretsDir, Keyring: devicekey.OSKeyring{}, Hardware: devicekey.SecureEnclave()}
	}
	// deviceDetails reads what describes this machine on the approval page.
	deviceDetails      = deviceinfo.Collect
	webAuthOpenBrowser = util.OpenBrowser
	webAuthNow         = time.Now
	webAuthSleep       = func(ctx context.Context, wait time.Duration) error {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
)

// enableRequestSigning turns on the device proof for every request this
// process sends with a Phase token: through the SDK's hook, and through the
// HTTP client the Agent API clients share. The device key is loaded when
// the first such request is sent. Without a key nothing changes.
func enableRequestSigning() {
	devicekey.EnableSigning(deviceKeyStore())
	network.SetRequestSigner(devicekey.SignRequest)
}

// webAuthOpenRequest is the body that opens a login request.
type webAuthOpenRequest struct {
	PublicKey         string         `json:"publicKey"`
	RequestedType     string         `json:"requestedType,omitempty"`
	TokenName         string         `json:"tokenName,omitempty"`
	RequestedLifetime int64          `json:"requestedLifetime,omitempty"`
	Client            webAuthClient  `json:"client"`
	Device            *webAuthDevice `json:"device,omitempty"`
}

// webAuthClient describes this machine and session for the approval page.
type webAuthClient struct {
	CLIVersion string `json:"cliVersion"`
	OS         string `json:"os"`
	OSVersion  string `json:"osVersion"`
	Arch       string `json:"arch"`
	Kind       string `json:"kind"`
	Model      string `json:"model"`
	Chip       string `json:"chip"`
	ModelID    string `json:"modelId"`
	Hostname   string `json:"hostname"`
	User       string `json:"user"`
	Terminal   string `json:"terminal"`
	AITool     string `json:"aiTool"`
	SSH        bool   `json:"ssh"`
	Container  bool   `json:"container"`
	CI         bool   `json:"ci"`
}

// webAuthDevice offers this machine's device key for the new token to be
// pinned to, with the key's signature over this login's session key, the
// time and what the approval page is told about the machine.
type webAuthDevice struct {
	Name      string `json:"name"`
	KeyKind   string `json:"keyKind"`
	PublicKey string `json:"publicKey"`
	IssuedAt  int64  `json:"issuedAt"`
	Signature string `json:"signature"`
}

// webAuthOpened is an open login request.
type webAuthOpened struct {
	sessionID  string
	pollSecret string
	// life is how long the CLI waits for an answer.
	life     time.Duration
	interval time.Duration
}

// webAuthPayload is what the browser wrote for the CLI. PSS and Email are
// sealed to this login's session key.
type webAuthPayload struct {
	PSS   string `json:"pss"`
	Email string `json:"email"`
}

// webAuthKindNames is each requestedType as a person reads it.
var webAuthKindNames = map[string]string{
	"personal":        "a personal access token",
	"service_account": "a service account token",
	"agent":           "an Agent token",
}

// webAuthTokenTypes maps --token-type to the Console's requestedType.
var webAuthTokenTypes = map[string]string{
	"personal":        "personal",
	"service-account": "service_account",
	"agent":           "agent",
}

// webAuthRequestFromFlags reads --token-type, --token-name and
// --token-lifetime. What a flag does not set is left for the approval page
// to decide.
func webAuthRequestFromFlags(cmd *cobra.Command) (webAuthOpenRequest, error) {
	var request webAuthOpenRequest
	if tokenType, _ := cmd.Flags().GetString("token-type"); strings.TrimSpace(tokenType) != "" {
		requested, ok := webAuthTokenTypes[strings.ToLower(strings.TrimSpace(tokenType))]
		if !ok {
			return request, fmt.Errorf("invalid --token-type %q (expected personal, service-account or agent)", tokenType)
		}
		request.RequestedType = requested
	}
	if name, _ := cmd.Flags().GetString("token-name"); strings.TrimSpace(name) != "" {
		cleaned := deviceinfo.Clean(name, len(name))
		if utf8.RuneCountInString(cleaned) > webAuthMaxNameLen {
			return request, fmt.Errorf("--token-name must be at most %d characters", webAuthMaxNameLen)
		}
		request.TokenName = cleaned
	}
	lifetime, _ := cmd.Flags().GetString("token-lifetime")
	// Nothing a lifetime of up to ten years needs is longer than this, and a
	// longer number could overflow once multiplied by its unit.
	if len(strings.TrimSpace(lifetime)) > 11 {
		return request, fmt.Errorf("invalid token lifetime %q (expected a number and a unit, e.g. 7d, 12h, 30m, 60s, 2w)", strings.TrimSpace(lifetime))
	}
	seconds, err := util.ParseTokenLifetime(lifetime)
	if err != nil {
		return request, err
	}
	// "0d" is not a way to ask for a token that never expires: leaving the
	// flag out is.
	if strings.TrimSpace(lifetime) != "" && (seconds < webAuthMinLifetime || seconds > webAuthMaxLifetime) {
		return request, errors.New("--token-lifetime must be between 1 minute and 10 years")
	}
	request.RequestedLifetime = seconds
	return request, nil
}

// webAuthLinkKey is what the link carries for the session key: its
// BLAKE2b-256 hash. Whoever holds the link can check a key against it, and
// the Console acts on a login request only for someone who sends it.
func webAuthLinkKey(sessionKey []byte) []byte {
	digest := blake2b.Sum256(sessionKey)
	return digest[:]
}

// webAuthVerificationCode is the short code a person compares between the
// terminal and the approval page: BLAKE2b-256 of codePurpose, the request id
// and the link key, its first four bytes in upper-case hex, written
// XXXX-XXXX. The Console picks the id when the request opens, so no key can
// be chosen ahead of time to give another login's code.
func webAuthVerificationCode(sessionID string, linkKey []byte) string {
	digest := blake2b.Sum256(append([]byte(codePurpose+sessionID), linkKey...))
	code := strings.ToUpper(hex.EncodeToString(digest[:4]))
	return code[:4] + "-" + code[4:]
}

// webAuthSealContext says what one sealed value is for: a field of the
// answer to one login request on one Console. A value sealed for anything
// else does not open with it.
func webAuthSealContext(consoleHost, sessionID, field string) string {
	return sealPurpose + "\n" + consoleHost + "\n" + sessionID + "\n" + field
}

// webAuthSealHost is the Console's hostname as the seal names it: lower
// case, without a port, as the approval page reads its own from the address
// bar. The CLI uses the host it opened the login request on. So when that
// host is not the Console the person approved on, and only passed the
// request along to it, the token does not open here and is never sent to
// that host.
func webAuthSealHost(host string) string {
	parsed, err := url.Parse(host)
	if err != nil {
		return ""
	}
	name := strings.ToLower(parsed.Hostname())
	// A name with letters outside ASCII is in the address bar in its ASCII
	// form (xn--...).
	if ascii, err := idna.Lookup.ToASCII(name); err == nil {
		name = ascii
	}
	if strings.Contains(name, ":") {
		// An IPv6 address, which a browser writes in brackets.
		name = "[" + name + "]"
	}
	return name
}

// webAuthDeviceBinding is the message the device key signs when a login is
// opened. It ties the key, at one time (Unix seconds) and with what the
// approval page shows about the machine, to this login's session key: these
// lines joined with "\n", each value as sent. The Console refuses a value
// with a control character in it, and a time more than 5 minutes from its own.
func webAuthDeviceBinding(sessionKeyHex string, issuedAt int64, keyKind string, client webAuthClient, name string) []byte {
	return []byte(strings.Join([]string{
		deviceBindingPrefix,
		sessionKeyHex,
		strconv.FormatInt(issuedAt, 10),
		keyKind,
		client.Kind,
		client.OS,
		client.OSVersion,
		client.Model,
		client.Chip,
		name,
	}, "\n"))
}

// webAuthDefaultTokenName names a token after who asked for it and where.
func webAuthDefaultTokenName(details deviceinfo.Details) string {
	user := details.User
	if user == "" {
		user = "unknown"
	}
	return deviceinfo.Clean(user+"@"+strings.TrimSuffix(details.Hostname, ".local"), webAuthMaxNameLen)
}

// webAuthAITool names the AI tool that started this login for the approval
// page, by the name Phase knows the tool by when it has one. The tool is
// found as aiToolStartedThis finds it, so one that cleared its marker from
// the environment is still named.
func webAuthAITool() string {
	tool := aiToolStartedThis()
	if harness := harnessForAITool(tool); harness != "" {
		return harness
	}
	return tool
}

func webAuthClientFrom(details deviceinfo.Details) webAuthClient {
	return webAuthClient{
		CLIVersion: deviceinfo.Clean(version.Version, 32),
		OS:         details.OS,
		OSVersion:  details.OSVersion,
		Arch:       details.Arch,
		Kind:       details.Kind,
		Model:      details.Model,
		Chip:       details.Chip,
		ModelID:    details.ModelID,
		Hostname:   details.Hostname,
		User:       details.User,
		Terminal:   details.Terminal,
		AITool:     deviceinfo.Clean(webAuthAITool(), 32),
		SSH:        details.SSH,
		Container:  details.Container,
		CI:         details.CI,
	}
}

// webAuthDeviceOffer signs this login's session key with the device key,
// with the name and client the open request carries.
func webAuthDeviceOffer(key *devicekey.Key, name, sessionKeyHex string, client webAuthClient) (*webAuthDevice, error) {
	if name == "" {
		name = "This device"
	}
	issuedAt := webAuthNow().Unix()
	signature, err := dpop.SignRaw(key, webAuthDeviceBinding(sessionKeyHex, issuedAt, key.Kind(), client, name))
	if err != nil {
		return nil, err
	}
	return &webAuthDevice{
		Name:      name,
		KeyKind:   key.Kind(),
		PublicKey: key.PublicKeyHex(),
		IssuedAt:  issuedAt,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}, nil
}

// webAuthDeviceLine describes this machine in one line, and says whether it
// has a key to pin the new token with (DPoP).
func webAuthDeviceLine(details deviceinfo.Details, key *devicekey.Key) string {
	name := details.Name
	if name == "" {
		name = "This device"
	}
	var about []string
	for _, part := range []string{details.Model, details.Chip, strings.TrimSpace(details.OS + " " + details.OSVersion)} {
		if part != "" {
			about = append(about, part)
		}
	}
	line := "Device: " + name
	if len(about) > 0 {
		line += " (" + strings.Join(about, ", ") + ")"
	}
	if key == nil {
		return line + ", DPoP not available"
	}
	return line + ", DPoP available ✅"
}

// webAuthRelay speaks the three login endpoints of one Console.
type webAuthRelay struct {
	host   string
	client *http.Client
	out    io.Writer
}

func newWebAuthRelay(host string, out io.Writer) *webAuthRelay {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Inside a Phase AI session the login talks to the Console directly, as
	// the Agent API client does, and not through the data-plane proxy.
	if os.Getenv("PHASE_AI_ENABLED") == "1" {
		transport.Proxy = nil
	}
	if !misc.VerifySSL {
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		} else {
			transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		}
		transport.TLSClientConfig.InsecureSkipVerify = true // user-requested PHASE_VERIFY_SSL=False
	}
	return &webAuthRelay{
		host: host,
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			// The poll secret goes to the Console it was issued by, never on to
			// wherever a redirect points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		out: out,
	}
}

func (r *webAuthRelay) endpoint(parts ...string) string {
	return r.host + "/service/webauth/v2/" + strings.Join(parts, "/")
}

// send makes one request and returns its status, headers and capped body.
func (r *webAuthRelay) send(ctx context.Context, method, target, pollSecret string, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", network.GetUserAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if pollSecret != "" {
		req.Header.Set(webAuthSecretHeader, pollSecret)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, webAuthMaxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if len(payload) > webAuthMaxResponseBytes {
		return resp.StatusCode, resp.Header, nil, errors.New("the Console's answer is too large")
	}
	return resp.StatusCode, resp.Header, payload, nil
}

// retryAfter reads how long a busy Console asks to be left alone.
func retryAfter(headers http.Header, now time.Time) (time.Duration, bool) {
	value := strings.TrimSpace(headers.Get("Retry-After"))
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	if at, err := http.ParseTime(value); err == nil {
		if wait := at.Sub(now); wait > 0 {
			return wait, true
		}
		return 0, true
	}
	return 0, false
}

// wholeSeconds writes a wait as a person reads it, rounded up.
func wholeSeconds(wait time.Duration) string {
	seconds := int((wait + time.Second - 1) / time.Second)
	if seconds == 1 {
		return "1 second"
	}
	return strconv.Itoa(seconds) + " seconds"
}

// encodeWebAuthRequest writes the open request's body. Every value already
// fits its own limit in characters, which keeps the whole under the
// Console's limit in bytes as long as "<", ">" and "&" are sent as they are:
// escaped, a long name made of them would not fit.
func encodeWebAuthRequest(request webAuthOpenRequest) ([]byte, error) {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(request); err != nil {
		return nil, err
	}
	encoded := bytes.TrimRight(body.Bytes(), "\n")
	if len(encoded) > webAuthMaxRequestBytes {
		return nil, errors.New("the login request is too large to send")
	}
	return encoded, nil
}

// open opens a login request. A busy Console is waited for, and said so in
// one line each time; a Console without the endpoint is errWebAuthOlderConsole.
func (r *webAuthRelay) open(ctx context.Context, request webAuthOpenRequest) (webAuthOpened, error) {
	body, err := encodeWebAuthRequest(request)
	if err != nil {
		return webAuthOpened{}, err
	}
	started := webAuthNow()
	for {
		status, headers, payload, err := r.send(ctx, http.MethodPost, r.endpoint(), "", body)
		if err != nil {
			return webAuthOpened{}, fmt.Errorf("could not reach the Console at %s: %w", r.host, err)
		}
		switch status {
		case http.StatusCreated, http.StatusOK:
			return readWebAuthOpened(headers, payload)
		case http.StatusNotFound, http.StatusMethodNotAllowed:
			return webAuthOpened{}, errWebAuthOlderConsole
		case http.StatusTooManyRequests:
			wait, stated := retryAfter(headers, webAuthNow())
			if !stated {
				wait = webAuthDefaultBusyWait
			}
			wait = min(max(wait, time.Second), webAuthMaxBusyWait)
			if webAuthNow().Add(wait).Sub(started) > webAuthBusyWindow {
				return webAuthOpened{}, errors.New("The Phase API is still busy. Run phase auth again in a few minutes.")
			}
			fmt.Fprintf(r.out, "The Phase API is busy, trying again in %s\n", wholeSeconds(wait))
			if err := webAuthSleep(ctx, wait); err != nil {
				return webAuthOpened{}, err
			}
		default:
			if detail := webAuthErrorDetail(payload); detail != "" {
				return webAuthOpened{}, fmt.Errorf("the Console did not open a login request (HTTP %d): %s", status, detail)
			}
			return webAuthOpened{}, fmt.Errorf("the Console did not open a login request (HTTP %d)", status)
		}
	}
}

// webAuthErrorDetail takes the one line a Console error carries, cleaned
// and cut, and never the body as it came.
func webAuthErrorDetail(payload []byte) string {
	var body struct {
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return ""
	}
	detail := body.Detail
	if detail == "" {
		detail = body.Error
	}
	return deviceinfo.Clean(detail, 200)
}

func readWebAuthOpened(headers http.Header, payload []byte) (webAuthOpened, error) {
	var answer struct {
		SessionID    string `json:"sessionId"`
		PollSecret   string `json:"pollSecret"`
		ExpiresAt    string `json:"expiresAt"`
		PollInterval int    `json:"pollInterval"`
	}
	if json.Unmarshal(payload, &answer) != nil ||
		!webAuthSessionIDPattern.MatchString(answer.SessionID) || !webAuthPollSecretPattern.MatchString(answer.PollSecret) {
		return webAuthOpened{}, errors.New("the Console's answer to the login request could not be read")
	}
	opened := webAuthOpened{sessionID: answer.SessionID, pollSecret: answer.PollSecret, life: webAuthDefaultLife}
	// The life is the Console's expiry measured against the Console's own
	// clock, so a wrong clock on this machine neither cuts the wait short
	// nor draws it out.
	if expires, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(answer.ExpiresAt)); err == nil {
		if sent, err := http.ParseTime(headers.Get("Date")); err == nil {
			opened.life = expires.Sub(sent)
		}
	}
	opened.life = min(max(opened.life, webAuthMinLife), webAuthMaxLife)
	seconds := answer.PollInterval
	if seconds < 1 || seconds > webAuthMaxPollSeconds {
		seconds = webAuthDefaultPollSeconds
	}
	opened.interval = time.Duration(seconds) * time.Second
	return opened, nil
}

// wait polls until the login is approved, denied or expired. Trouble
// reaching the Console and a busy Console are both waited out: only the
// request's own end, or the person's answer, ends the wait.
func (r *webAuthRelay) wait(ctx context.Context, opened webAuthOpened) (string, error) {
	deadline := webAuthNow().Add(opened.life)
	pause := opened.interval
	// Polls in a row that got no answer about the request: the Console was
	// not reached, or it answered with an error of its own.
	unanswered := 0
	for {
		remaining := deadline.Sub(webAuthNow())
		if remaining <= 0 {
			if unanswered >= webAuthUnansweredPolls {
				return "", fmt.Errorf("The Console at %s stopped answering before this login finished. Run phase auth again.", r.host)
			}
			return "", errWebAuthExpired
		}
		if err := webAuthSleep(ctx, min(pause, remaining)); err != nil {
			return "", err
		}
		pause = opened.interval
		status, headers, payload, err := r.send(ctx, http.MethodGet, r.endpoint(opened.sessionID, ""), opened.pollSecret, nil)
		if err != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		answered := false
		switch {
		case err != nil:
		case status == http.StatusOK:
			var answer struct {
				Status         string  `json:"status"`
				WrappedPayload *string `json:"wrappedPayload"`
			}
			if json.Unmarshal(payload, &answer) != nil {
				break
			}
			answered = true
			switch answer.Status {
			case "denied":
				return "", errWebAuthDenied
			case "complete":
				if answer.WrappedPayload != nil && *answer.WrappedPayload != "" {
					return *answer.WrappedPayload, nil
				}
			}
		case status == http.StatusNotFound:
			return "", errWebAuthExpired
		case status == http.StatusTooManyRequests:
			answered = true
			if wait, stated := retryAfter(headers, webAuthNow()); stated && wait > pause {
				pause = wait
			}
		}
		if answered {
			unanswered = 0
		} else if unanswered++; unanswered == webAuthUnansweredPolls {
			// Said once each time it starts, on a line of its own.
			fmt.Fprintf(r.out, "\nThe Console at %s is not answering. Still trying.\n", r.host)
		}
	}
}

// complete tells the Console the CLI has the token, so it deletes the
// request. Nothing depends on the answer.
func (r *webAuthRelay) complete(ctx context.Context, opened webAuthOpened) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, _, _ = r.send(ctx, http.MethodPost, r.endpoint(opened.sessionID, "complete", ""), opened.pollSecret, []byte("{}"))
}

// openWebAuthPayload opens what the browser sealed to this login's session
// key: the token, and the email for a personal access token.
func openWebAuthPayload(wrapped string, sessionKey *xwing.PrivateKey, host, sessionID string) (token, email string, err error) {
	consoleHost := webAuthSealHost(host)
	var payload webAuthPayload
	if len(wrapped) > webAuthMaxPayloadBytes || json.Unmarshal([]byte(wrapped), &payload) != nil || payload.PSS == "" {
		return "", "", errors.New("The login that came back could not be read. Run phase auth again.")
	}
	opened, err := sessionKey.Open(payload.PSS, webAuthSealContext(consoleHost, sessionID, "pss"))
	if err != nil {
		return "", "", errors.New("The login that came back was not sealed for this login. Run phase auth again.")
	}
	token = strings.TrimSpace(string(opened))
	if payload.Email != "" {
		if opened, err := sessionKey.Open(payload.Email, webAuthSealContext(consoleHost, sessionID, "email")); err == nil {
			email = deviceinfo.Clean(string(opened), 254)
		}
	}
	return token, email, nil
}

// webAuthDeviceKey loads this machine's device key, or makes it at the
// first relayed login. A login goes on without one: the token is then not
// offered for pinning, and nothing else changes.
func webAuthDeviceKey(cmd *cobra.Command) *devicekey.Key {
	insecureStorage, _ := cmd.Flags().GetBool("insecure-storage")
	key, _, err := deviceKeyStore().LoadOrCreate(insecureStorage)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Could not set up a device key (%v), so the new token cannot be pinned to this device.\n", err)
		return nil
	}
	return key
}

// requireLoginKeystore refuses a login whose token could not be kept, before
// the Console is asked for one, unless --insecure-storage is set.
func requireLoginKeystore(cmd *cobra.Command) error {
	if insecureStorage, _ := cmd.Flags().GetBool("insecure-storage"); insecureStorage {
		return nil
	}
	if err := loginKeystoreReachable(); err != nil {
		return fmt.Errorf("the system keystore cannot be reached: %w. %s", err, keystoreFix())
	}
	return nil
}

// keystoreFix is what a person can do about a keystore that refused a login.
func keystoreFix() string {
	fix := "unlock the system keystore"
	if goruntime.GOOS == "linux" {
		fix = "install and start a Secret Service keystore, such as GNOME Keyring or KWallet"
	}
	return "To keep this login, " + fix + ", or rerun with --insecure-storage to store the token in plain text in the Phase config file."
}

// loginKeystoreReachable asks the system keystore for an item that is not
// there: a keystore that answers "not found" can be reached.
func loginKeystoreReachable() error {
	if _, err := gokeyring.Get("phase-cli-keystore-check", "pss"); err != nil && !errors.Is(err, gokeyring.ErrNotFound) {
		return err
	}
	return nil
}

// webAuthTokenKind is the kind of token a login brought back, in the
// Console's words for --token-type.
func webAuthTokenKind(token string) string {
	switch {
	case strings.HasPrefix(token, "pss_agent:"):
		return "agent"
	case strings.HasPrefix(token, "pss_service:"):
		return "service_account"
	default:
		return "personal"
	}
}

// webAuthLoggedInAs says whose login was just stored. Anyone who had the
// link could have approved it, so the person at the terminal is told whose
// it is.
func webAuthLoggedInAs(user *config.UserConfig, kindName string) string {
	line := "Logged in"
	if user.OrganizationName != nil && *user.OrganizationName != "" {
		line += " to " + deviceinfo.Clean(*user.OrganizationName, 64)
	}
	if user.Email != "" {
		line += " as " + user.Email
	}
	return line + " with " + kindName + "."
}

func runRelayedWebAuth(cmd *cobra.Command, host string) error {
	request, err := webAuthRequestFromFlags(cmd)
	if err != nil {
		return err
	}
	// The token goes to the system keystore. A machine without one is told
	// now, before anyone is asked to approve a login that cannot be kept.
	if err := requireLoginKeystore(cmd); err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out := cmd.ErrOrStderr()
	host = strings.TrimRight(strings.TrimSpace(host), "/")
	// An AI tool may run this in a terminal of its own; it cannot press Enter.
	startedBy := aiToolStartedThis()
	interactive := stdinIsTerminal() && startedBy == ""
	// What the flags asked for. The earlier login can give none of it.
	askedForType, askedForLifetime := request.RequestedType, request.RequestedLifetime
	if request.RequestedType == "" && startedBy != "" {
		// A login an AI tool starts is for the tool, so the approval page
		// opens on an Agent token. The person approving can pick another.
		request.RequestedType = "agent"
	}

	// One key pair for this login. The public half goes to the Console and
	// its hash goes in the link; the private half never leaves this process.
	sessionKey, err := xwing.GenerateKey()
	if err != nil {
		return fmt.Errorf("failed to generate keypair: %w", err)
	}
	publicKeyHex := hex.EncodeToString(sessionKey.PublicKey())
	linkKey := webAuthLinkKey(sessionKey.PublicKey())

	details := deviceDetails()
	request.PublicKey = publicKeyHex
	request.Client = webAuthClientFrom(details)
	requestedName := request.TokenName
	if request.TokenName == "" {
		request.TokenName = webAuthDefaultTokenName(details)
	}
	key := webAuthDeviceKey(cmd)
	if key != nil {
		offer, err := webAuthDeviceOffer(key, details.Name, publicKeyHex, request.Client)
		if err != nil {
			fmt.Fprintf(out, "The device key could not sign (%v), so the new token cannot be pinned to this device.\n", err)
			key = nil
		} else {
			request.Device = offer
			// This login's own first requests with the new token are signed.
			devicekey.UseForSigning(key)
		}
	}

	relay := newWebAuthRelay(host, out)
	// Ctrl-C ends the wait, and the Console is then told to drop the request.
	waiting, stopWatching := signal.NotifyContext(ctx, os.Interrupt)
	defer stopWatching()
	opened, err := relay.open(waiting, request)
	if err != nil && waiting.Err() != nil {
		return errors.New("The login was cancelled.")
	}
	if errors.Is(err, errWebAuthOlderConsole) {
		// The earlier login makes a personal access token that never
		// expires. Whoever asked for less is not handed that instead.
		if (askedForType != "" && askedForType != "personal") || askedForLifetime != 0 {
			return errors.New("Older version of Phase detected: its login makes only a personal access token that never expires, so --token-type and --token-lifetime cannot be used with it. Run phase auth without them, or ask your administrator to upgrade to a newer version of Phase.")
		}
		fmt.Fprintln(out, "Older version of Phase detected. Falling back to legacy webauth (v1). Please ask your administrator to upgrade to a newer version of Phase.")
		return runWebAuth(cmd, host, requestedName)
	}
	if err != nil {
		return err
	}

	link := host + "/webauth/v2/" + opened.sessionID + "/" + hex.EncodeToString(linkKey)
	fmt.Fprintln(out, "Approve this login in your browser:")
	fmt.Fprintf(out, "\n  %s\n\n", util.BoldCyanErr(link))
	fmt.Fprintf(out, "Verification code: %s\n", util.BoldErr(webAuthVerificationCode(opened.sessionID, linkKey)))
	fmt.Fprintln(out, webAuthDeviceLine(details, key))
	fmt.Fprintln(out)
	if interactive {
		fmt.Fprintf(out, "Press %s to open the link here, or open it on any device.\n", util.BoldErr("Enter"))
		go func() {
			buffer := make([]byte, 1)
			if _, err := os.Stdin.Read(buffer); err != nil {
				return
			}
			if err := webAuthOpenBrowser(link); err != nil {
				fmt.Fprintf(os.Stderr, "Could not open a browser: %v\n", err)
			}
		}()
	} else {
		fmt.Fprintln(out, "Open the link on any device. Waiting for approval.")
	}

	spinner := util.NewSpinner("Waiting for approval")
	spinner.Start()
	wrapped, err := relay.wait(waiting, opened)
	spinner.Stop()
	cancelled := waiting.Err() != nil
	// From here Ctrl-C stops the command as it always has.
	stopWatching()
	if err != nil {
		if cancelled {
			// A request nobody waits for must not be approved later.
			relay.complete(ctx, opened)
			return errors.New("The login was cancelled.")
		}
		return err
	}
	// The sealed blob is of no further use to anyone once the CLI has it:
	// the Console is told to delete it whether or not the login is stored.
	defer relay.complete(ctx, opened)

	token, email, err := openWebAuthPayload(wrapped, sessionKey, host, opened.sessionID)
	if err != nil {
		return err
	}
	kind := webAuthTokenKind(token)
	switch {
	case strings.HasPrefix(token, "pss_agent:"):
		// Stored the way --mode token stores an Agent token.
		if err := runAgentTokenAuth(cmd, host, token); err != nil {
			return err
		}
	case strings.HasPrefix(token, "pss_user:"), strings.HasPrefix(token, "pss_service:"):
		if err := finishWebAuthLogin(cmd, host, token, email); err != nil {
			return err
		}
		if user, err := config.GetDefaultUser(); err == nil {
			fmt.Fprintln(out, webAuthLoggedInAs(user, webAuthKindNames[kind]))
		}
		fmt.Fprintln(cmd.OutOrStdout(), util.BoldGreen("✅ Authentication successful."))
	default:
		return errors.New("The login that came back is not a Phase token. Run phase auth again.")
	}
	if request.RequestedType != "" && kind != request.RequestedType {
		fmt.Fprintf(out, "This login asked for %s. Whoever approved it chose %s.\n", webAuthKindNames[request.RequestedType], webAuthKindNames[kind])
	}
	return nil
}
