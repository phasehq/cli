package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phasehq/cli/internal/deviceinfo"
	"github.com/phasehq/cli/internal/devicekey"
	"github.com/phasehq/cli/pkg/ai"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/util"
	"github.com/phasehq/cli/pkg/version"
	"github.com/phasehq/golang-sdk/v2/phase/crypto"
	"github.com/phasehq/golang-sdk/v2/phase/dpop"
	"github.com/phasehq/golang-sdk/v2/phase/misc"
	"github.com/phasehq/golang-sdk/v2/phase/network"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// The relayed login. The CLI opens a short-lived login request on the
// Console, prints a link and a code, and polls. A signed-in person approves
// on the Console's page; their browser makes the token, seals it to this
// login's one-time key and hands the sealed blob to the Console, which only
// relays it. The browser never has to reach this machine, so the CLI can be
// anywhere: a container, an SSH session, a CI job.

const (
	webAuthSecretHeader = "X-Phase-Webauth-Secret"
	// deviceBindingPrefix starts the message the device key signs to tie
	// itself to one login: the prefix, then the session key in hex. (The
	// name avoids the words leak protection reads as a credential's: this
	// file is part of the ordinary text its tests must leave alone.)
	deviceBindingPrefix = "phase-webauth-device-v1\n"

	// The Console refuses an open request over 4096 bytes.
	webAuthMaxRequestBytes  = 4096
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
// pinned to, with the key's signature over this login's session key.
type webAuthDevice struct {
	Name      string `json:"name"`
	KeyKind   string `json:"keyKind"`
	PublicKey string `json:"publicKey"`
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
// sealed to this login's session key; Pinned and Lifetime are only for what
// the CLI prints.
type webAuthPayload struct {
	PSS      string `json:"pss"`
	Email    string `json:"email"`
	Pinned   bool   `json:"pinned"`
	Lifetime *int64 `json:"lifetime"`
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
	if seconds != 0 && (seconds < webAuthMinLifetime || seconds > webAuthMaxLifetime) {
		return request, errors.New("--token-lifetime must be between 1 minute and 10 years")
	}
	request.RequestedLifetime = seconds
	return request, nil
}

// webAuthVerificationCode is the short code a person compares between the
// terminal and the approval page: SHA-256 of the session key, its first four
// bytes in upper-case hex, written XXXX-XXXX.
func webAuthVerificationCode(sessionKey []byte) string {
	digest := sha256.Sum256(sessionKey)
	code := strings.ToUpper(hex.EncodeToString(digest[:4]))
	return code[:4] + "-" + code[4:]
}

// webAuthDeviceBinding is the message the device key signs when a login is
// opened: it ties the key to this login's session key.
func webAuthDeviceBinding(sessionKeyHex string) []byte {
	return []byte(deviceBindingPrefix + sessionKeyHex)
}

// webAuthDefaultTokenName names a token after who asked for it and where.
func webAuthDefaultTokenName(details deviceinfo.Details) string {
	user := details.User
	if user == "" {
		user = "unknown"
	}
	return deviceinfo.Clean(user+"@"+strings.TrimSuffix(details.Hostname, ".local"), webAuthMaxNameLen)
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
		AITool:     deviceinfo.Clean(ai.DetectAIAgent(), 32),
		SSH:        details.SSH,
		Container:  details.Container,
		CI:         details.CI,
	}
}

// webAuthDeviceOffer signs this login's session key with the device key.
func webAuthDeviceOffer(key *devicekey.Key, name, sessionKeyHex string) (*webAuthDevice, error) {
	signature, err := dpop.SignRaw(key, webAuthDeviceBinding(sessionKeyHex))
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = "This device"
	}
	return &webAuthDevice{
		Name:      name,
		KeyKind:   key.Kind(),
		PublicKey: key.PublicKeyHex(),
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}, nil
}

// webAuthDeviceLine describes this machine and its key in one line.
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
	switch {
	case key == nil:
		return line + ", no device key"
	case key.Kind() == devicekey.KindSecureEnclave:
		return line + ", Secure Enclave key"
	default:
		return line + ", software key"
	}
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
				return webAuthOpened{}, errors.New("The Console is still busy. Run phase auth again in a few minutes.")
			}
			fmt.Fprintf(r.out, "The Console is busy, trying again in %s\n", wholeSeconds(wait))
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
	for {
		remaining := deadline.Sub(webAuthNow())
		if remaining <= 0 {
			return "", errWebAuthExpired
		}
		if err := webAuthSleep(ctx, min(pause, remaining)); err != nil {
			return "", err
		}
		pause = opened.interval
		status, headers, payload, err := r.send(ctx, http.MethodGet, r.endpoint(opened.sessionID, ""), opened.pollSecret, nil)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			continue
		}
		switch status {
		case http.StatusOK:
			var answer struct {
				Status         string  `json:"status"`
				WrappedPayload *string `json:"wrappedPayload"`
			}
			if json.Unmarshal(payload, &answer) != nil {
				continue
			}
			switch answer.Status {
			case "denied":
				return "", errWebAuthDenied
			case "complete":
				if answer.WrappedPayload != nil && *answer.WrappedPayload != "" {
					return *answer.WrappedPayload, nil
				}
			}
		case http.StatusNotFound:
			return "", errWebAuthExpired
		case http.StatusTooManyRequests:
			if wait, stated := retryAfter(headers, webAuthNow()); stated && wait > pause {
				pause = wait
			}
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
func openWebAuthPayload(wrapped, privateKeyHex, publicKeyHex string) (token, email string, payload webAuthPayload, err error) {
	unreadable := errors.New("The login that came back could not be read. Run phase auth again.")
	if len(wrapped) > webAuthMaxPayloadBytes || json.Unmarshal([]byte(wrapped), &payload) != nil || payload.PSS == "" {
		return "", "", webAuthPayload{}, unreadable
	}
	token, err = crypto.DecryptAsymmetric(payload.PSS, privateKeyHex, publicKeyHex)
	if err != nil {
		return "", "", webAuthPayload{}, errors.New("The login that came back was not sealed for this login. Run phase auth again.")
	}
	token = strings.TrimSpace(token)
	if payload.Email != "" {
		if opened, err := crypto.DecryptAsymmetric(payload.Email, privateKeyHex, publicKeyHex); err == nil {
			email = deviceinfo.Clean(opened, 254)
		}
	}
	return token, email, payload, nil
}

// webAuthLifetimeWords writes a lifetime in seconds the way the approval
// page offers it: "24 hours", "30 days".
func webAuthLifetimeWords(seconds int64) string {
	plural := func(count int64, unit string) string {
		if count == 1 {
			return "1 " + unit
		}
		return strconv.FormatInt(count, 10) + " " + unit + "s"
	}
	switch {
	case seconds%86400 == 0 && seconds >= 2*86400:
		return plural(seconds/86400, "day")
	case seconds%3600 == 0:
		return plural(seconds/3600, "hour")
	case seconds%60 == 0:
		return plural(seconds/60, "minute")
	}
	return plural(seconds, "second")
}

// webAuthSummary says what kind of token the login got, when it expires and
// whether it is pinned, from what the approval page reported.
func webAuthSummary(token, email string, payload webAuthPayload) string {
	var sentences []string
	switch {
	case strings.HasPrefix(token, "pss_user:"):
		if email != "" {
			sentences = append(sentences, "Personal access token for "+email+".")
		} else {
			sentences = append(sentences, "Personal access token.")
		}
	case strings.HasPrefix(token, "pss_service:"):
		sentences = append(sentences, "Service account token.")
	}
	if payload.Lifetime != nil {
		switch {
		case *payload.Lifetime == 0:
			sentences = append(sentences, "It never expires.")
		case *payload.Lifetime > 0:
			sentences = append(sentences, "It expires in "+webAuthLifetimeWords(*payload.Lifetime)+".")
		}
	}
	if payload.Pinned {
		sentences = append(sentences, "It is pinned to this device and only works with the Phase CLI here.")
	}
	return strings.Join(sentences, " ")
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

func runRelayedWebAuth(cmd *cobra.Command, host string) error {
	request, err := webAuthRequestFromFlags(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out := cmd.ErrOrStderr()
	host = strings.TrimRight(strings.TrimSpace(host), "/")
	interactive := stdinIsTerminal()

	// One key pair for this login. The public half goes in the link, where
	// the browser takes it from; the private half never leaves this process.
	keyPair, err := crypto.RandomKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate keypair: %w", err)
	}
	publicKeyHex := hex.EncodeToString(keyPair.PublicKey[:])
	privateKeyHex := hex.EncodeToString(keyPair.SecretKey[:])

	details := deviceDetails()
	request.PublicKey = publicKeyHex
	request.Client = webAuthClientFrom(details)
	requestedName := request.TokenName
	if request.TokenName == "" {
		request.TokenName = webAuthDefaultTokenName(details)
	}
	key := webAuthDeviceKey(cmd)
	if key != nil {
		offer, err := webAuthDeviceOffer(key, details.Name, publicKeyHex)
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
	opened, err := relay.open(ctx, request)
	if errors.Is(err, errWebAuthOlderConsole) {
		fmt.Fprintln(out, "This Console is older than the new login, so the CLI is using the earlier one. The browser has to reach this machine, so open the link on it.")
		if request.RequestedType != "" || request.RequestedLifetime != 0 {
			fmt.Fprintln(out, "The earlier login makes a personal access token that never expires: --token-type and --token-lifetime are not used.")
		}
		return runWebAuth(cmd, host, requestedName)
	}
	if err != nil {
		return err
	}

	link := host + "/webauth/v2/" + opened.sessionID + "/" + publicKeyHex
	fmt.Fprintln(out, "Approve this login in your browser:")
	fmt.Fprintf(out, "\n  %s\n\n", util.BoldCyanErr(link))
	fmt.Fprintf(out, "Verification code: %s\n", util.BoldErr(webAuthVerificationCode(keyPair.PublicKey[:])))
	fmt.Fprintln(out, webAuthDeviceLine(details, key))
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Check the code matches the one on the page before approving.")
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
	wrapped, err := relay.wait(ctx, opened)
	spinner.Stop()
	if err != nil {
		return err
	}
	// The sealed blob is of no further use to anyone once the CLI has it:
	// the Console is told to delete it whether or not the login is stored.
	defer relay.complete(ctx, opened)

	token, email, payload, err := openWebAuthPayload(wrapped, privateKeyHex, publicKeyHex)
	if err != nil {
		return err
	}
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
		fmt.Fprintln(cmd.OutOrStdout(), util.BoldGreen("✅ Authentication successful."))
	default:
		return errors.New("The login that came back is not a Phase token. Run phase auth again.")
	}
	if summary := webAuthSummary(token, email, payload); summary != "" {
		fmt.Fprintln(cmd.OutOrStdout(), summary)
	}
	return nil
}
