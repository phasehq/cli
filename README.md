# phase cli

```
λ phase --help
Keep Secrets.

             /$$
            | $$
    /$$$$$$ | $$$$$$$   /$$$$$$   /$$$$$$$  /$$$$$$
   /$$__  $$| $$__  $$ |____  $$ /$$_____/ /$$__  $$
  | $$  \ $$| $$  \ $$  /$$$$$$$|  $$$$$$ | $$$$$$$$
  | $$  | $$| $$  | $$ /$$__  $$ \____  $$| $$_____/
  | $$$$$$$/| $$  | $$|  $$$$$$$ /$$$$$$$/|  $$$$$$$
  | $$____/ |__/  |__/ \_______/|_______/  \_______/
  | $$
  |__/

Commands:
  auth                              💻 Authenticate with Phase
  init                              🔗 Link your project with your Phase app
  run                               🚀 Run and inject secrets to your app
  shell                             🐚 Launch a sub-shell with secrets as environment variables
  apps list                         📱 List available apps and their environments
  secrets list                      📇 List all the secrets
  secrets get                       🔍 Fetch details about one or more secrets in JSON
  secrets create                    💳 Create a new secret
  secrets update                    📝 Update an existing secret
  secrets delete                    🗑️ Delete secrets
  secrets import                    📩 Import secrets from a .env file
  secrets export                    🥡 Export secrets in a specific format
  dynamic-secrets list              📇 List dynamic secrets & metadata
  dynamic-secrets lease generate    ✨ Generate a lease (create fresh dynamic secret)
  dynamic-secrets lease get         🔍 Get leases for a dynamic secret
  dynamic-secrets lease renew       🔁 Renew a lease
  dynamic-secrets lease revoke      🗑️ Revoke a lease
  users whoami                      🙋 See details of the current user
  users switch                      🪄 Switch between Phase users, orgs and hosts
  users logout                      🏃 Logout from phase-cli
  users keyring                     🔐 Display information about the Phase keyring
  ai enable                         🪄 Enable the local Phase AI credential proxy
  ai disable                        🚫 Disable AI integrations
  ai status                         📡 Show Phase AI setup and proxy health
  ai skill                          📄 Print the Phase AI skill document
  ai guide                          📖 Print a Phase AI guide for Agents
  ai run                            🚀 Launch an AI Agent behind the Phase AI credential proxy
  ai exec                           ⚡ Execute one command behind a transient Phase AI credential proxy
  up                                🚇 Send this machine's traffic through Phase
  down                              Stop sending this machine's traffic through Phase
  status                            Show what phase up is doing
  console                           🖥️ Open the Phase Console in your browser
  docs                              📖 Open the Phase CLI Docs in your browser
  completion                        ⌨️ Generate the autocompletion script for the specified shell

Flags:
  -h, --help      help for phase
  -v, --version   version for phase
```

## Features

- **End-to-end encryption** — App secrets in E2E mode are encrypted client-side before leaving your machine
- **Secret types** — `config` (non-sensitive), `secret` (sensitive), and `sealed` (write-only) with enforced visibility rules; when the CLI detects that an AI tool runs it with Phase AI enabled, `secret` and `sealed` values are hidden (see the limits under [AI Agent proxy](#ai-agent-proxy))
- **`phase run`** — inject secrets as environment variables into any command without code changes
- **`phase shell`** — launch a sub-shell (bash, zsh, fish, etc.) with secrets preloaded
- **Dynamic secrets** — generate short-lived credentials (e.g. AWS IAM) with automatic lease management (generate, renew, revoke)
- **Secret references** — reference secrets across environments and apps, resolved automatically at runtime
- **Personal overrides** — override shared secrets locally without affecting your team
- **Import / Export** — import from `.env` files; export to dotenv, JSON, YAML, TOML, CSV, XML, HCL, INI, Java properties, and more
- **Path-based organisation** — organise secrets in hierarchical paths for monorepos and microservices
- **Tagging** — tag secrets and filter operations by tag
- **Random secret generation** — generate hex, alphanumeric, base64, base64url, 128-bit, or 256-bit keys on create or update
- **AI Agent proxy** — workflow-scoped third-party Integration credentials for HTTP, PostgreSQL, and AWS without exposing live material
- **Multiple auth methods** — browser login, personal access tokens, service account tokens, Agent tokens, and AWS IAM identity auth
- **Multi-user & multi-org** — switch between Phase accounts, orgs and self-hosted instances
- **OS keyring integration** — credentials stored in macOS Keychain, GNOME Keyring, or Windows Credential Manager. Any program running as your OS user can read the saved login from there (on macOS through `/usr/bin/security`), so an agent with a shell under your user can read it too; to keep the login out of an agent's reach, run the agent as a different OS user
- **Multiple environments** — dev, staging, production, and custom environments with per-project defaults via `phase init`

## Installation

You can install Phase CLI using curl:

```bash
curl -fsSL https://pkg.phase.dev/install.sh | bash
```

## Usage

### Prerequisites

- Create an app in the [Phase Console](https://console.phase.dev)

### Login

```bash
phase auth
```

### Initialize

Link the Phase CLI to your project:

```bash
phase init
```

Or non-interactively:

```bash
phase apps list                                    # find your app ID
phase init --app-id "your-app-id" --env Development
```

### Import .env (optional)

Import and encrypt existing secrets and environment variables:

```bash
phase secrets import .env
```

### List / view secrets

```bash
phase secrets list --show
```

### Run and inject secrets

```bash
phase run 'npm start'
phase run 'go run main.go'
phase run --env production 'python manage.py runserver'
```

## AI Agent proxy

Phase AI gives coding agents (Claude Code, Cursor, Codex, OpenCode, VS Code Copilot) workflow-scoped access to third-party services (HTTP APIs, AWS, PostgreSQL) without ever handing them a live credential. The agent's process receives decoys; a local proxy on `127.0.0.1:9543` (PostgreSQL adapter on `9544`) swaps them for the real credential on the way out, enforces the Connections approved in the Phase Console, and blocks calls that would mint new credentials.

```bash
phase ai enable --harness claude-code   # install the hook/plugin and skill for one harness; repeat for others
phase ai status                          # setup, proxy health, Connections, CA expiry
phase ai disable
```

- **Claude Code and OpenCode** get the Phase environment automatically: provider CLIs just work while the proxy runs, and fall back to failing on the decoy (not to ambient credentials) when it is down. On the very first start after `phase ai enable`, Claude Code or OpenCode may begin before Phase is ready; that session's commands then run without the Phase environment, with the machine's ambient credentials. Start a new session once `phase ai status` shows the proxy running.
- **Cursor and Codex** run Phase-managed commands explicitly with `phase ai exec -- <command>` (`--connection <id>` picks one of several identities for a service); `phase ai run -- <agent>` launches a harness inside the environment.
- One short skill, `phase-cli`, is installed per harness for both Connections and Phase app secrets; it replaces the application-secrets skill earlier releases installed under the same name. Agents read the detail on demand with `phase ai guide [topic]`, reach the proxy's control API at `http://phase.invalid`, and can request new Connections, which a human approves in the Console.

**What depends on detecting the agent.** Masking of `secret` and `sealed` values, and the refusal to run `phase ai enable` and `phase ai disable`, work only when the CLI detects an AI tool from the environment variables the tool sets. An agent can remove those variables, so these guard against mistakes, not against an agent that sets out to get past them; run `phase ai enable` and `disable` yourself. For an agent you do not trust at all, log that OS user in with an Agent token only, with no personal login saved: an Agent login reaches only what its Workflow is granted, and `phase secrets get` and `list` mask its values whether or not an agent is detected.

**Leak protection.** Inside a Phase AI session, every secret value the CLI hands out (`phase secrets export`, `get`, `list --show`, `phase run`, `phase shell`, dynamic secret leases) is registered with the proxy as keyed hashes, never as plaintext, and the proxy replaces it with a `ph:<type>:<id>` placeholder in the requests AI tools send to their model providers; Phase tokens are replaced too, and other well-known token formats in the requests that carry the conversation. A command in a shell that does not load the Phase environment registers with the proxy the harness hooks keep running, when one runs. A value in a URL or in a binary body or message blocks the request instead; one in a header is only reported, since the harness's own headers may carry a registered value on every request. Cursor's traffic is protobuf, in which no length may change: there a value is overwritten where it sits, by its placeholder padded with `*` to the value's length (`ph:secret:<id>*****`), or cut to it when the value is the shorter. Text the provider signed or encrypted (thinking blocks, `encrypted_content`) is never changed, only reported. `PHASE_AI_LEAK_PROTECTION` in the proxy's environment sets the mode: `censor` (default), `observe` (report only) or `off`; `phase ai status` shows it. The limits, in plain words:

- Only traffic that already passes through the Phase AI proxy is covered: everything under `phase ai run`, and the shell commands of harnesses that load the Phase environment. A harness's own model traffic outside `phase ai run` is read only while `phase up` runs (macOS and Linux).
- Only the model hosts of known harnesses are read: `api.anthropic.com`, `chatgpt.com/backend-api/`, `api.openai.com`, `openrouter.ai`, `opencode.ai`, and `cursor.sh` with every name under it. Every one of these hosts is read whichever harness the session was started for, so a harness started from another harness's shell is covered too.
- Cursor's command-line agent (`cursor-agent`) is read: its calls to `api2.cursor.sh`, and the stream of its session, which goes over HTTP/2 to a host named for the session's region. In the Cursor desktop app some processes refuse the proxy's certificate. After two refusals in a row the host they refused is passed through unread for a while, for every Cursor process, and that is reported: a `bypass` event in the Console, and the host under `not inspected` with `tls_refused` in `phase ai status`. Secrets sent there in that time reach Cursor.
- OpenCode's hosted models (`opencode.ai`) answer only OpenCode's own TLS, so for that host the proxy re-sends what it has read over a connection that opens with a copy of the TLS hello OpenCode sent; when OpenCode offers to resume an earlier TLS session, the copy is of its hello without the session. A connection it cannot open that way (the service picks HTTP/2, the proxy's own handshake with the service fails, or the hello says early data follows) is passed through unread and reported as an `unread` event with the reason.
- A part of a secret is only certain to be caught when it is at least 23 characters long; a value under 12 characters, or with little variety, is not protected at all (the count shows in `phase ai status`).
- Responses are not inspected, and a value transformed in an unusual way (reversed, split, encrypted) is not found. It is protection against accidents, not against a tool that sets out to get a value past it.

`phase ai enable` creates a per-installation CA (valid 90 days, renewed automatically) and offers to trust it for the current user; it never changes system-wide trust or requires sudo. Command-line tools and SDKs trust the CA through the proxy environment either way; the user trust store matters for browsers and for Go programs on macOS and Windows. On Linux the offer needs NSS certutil (`libnss3-tools` on Debian/Ubuntu, `nss-tools` on Fedora/RHEL/Alpine, `nss` on Arch, `mozilla-nss-tools` on openSUSE) and is skipped with a hint when it is missing. On a machine with no system keystore the CA key is kept in memory only: each proxy start creates a new CA, and `phase ai enable` creates none and offers no trust.

## Development

### Prerequisites

- [Go](https://go.dev/dl/) 1.25 or later

### Project structure

```text
src/
├── main.go          # Entrypoint
├── cmd/             # Cobra command definitions
├── internal/        # Agent API, runtime, and proxy internals
├── pkg/
│   ├── ai/          # Agent detection and embedded skill
│   ├── config/      # Config file handling
│   ├── keyring/     # OS keyring integration
│   ├── proxy/       # CA, environment, routing, and injection helpers
│   └── version/     # Version constant
└── go.mod
```

### Run from source

```bash
cd src
go run main.go --help
```

### Build a binary

```bash
cd src
go build -o phase .
./phase --version
```

You can set the version at build time with `-ldflags`:

```bash
go build -ldflags "-X github.com/phasehq/cli/pkg/version.Version=2.0.0" -o phase .
```

### Install locally (development)

Build and install to `/usr/local/bin` so `phase` is available globally:

```bash
cd src
sudo go build -o /usr/local/bin/phase .
phase --version
```

Or if `$GOPATH/bin` is in your `$PATH`:

```bash
cd src
go build -o $(go env GOPATH)/bin/phase .
```

### Run tests

```bash
cd src
go test ./...
```

### Local SDK development

The CLI uses the Phase Go SDK via a `replace` directive in `go.mod`. To develop against a local copy of the SDK:

```go
// go.mod
replace github.com/phasehq/golang-sdk/v2 => /path/to/your/golang-sdk
```
