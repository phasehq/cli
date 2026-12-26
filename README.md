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
- **Secret types** — `config` (non-sensitive), `secret` (sensitive), and `sealed` (write-only) with enforced visibility rules; when the CLI detects that an AI tool runs it with Phase AI enabled, `secret` and `sealed` values are hidden (see [AI Agents](#ai-agents))
- **`phase run`** — inject secrets as environment variables into any command without code changes
- **`phase shell`** — launch a sub-shell (bash, zsh, fish, etc.) with secrets preloaded
- **Dynamic secrets** — generate short-lived credentials (e.g. AWS IAM) with automatic lease management (generate, renew, revoke)
- **Secret references** — reference secrets across environments and apps, resolved automatically at runtime
- **Personal overrides** — override shared secrets locally without affecting your team
- **Import / Export** — import from `.env` files; export to dotenv, JSON, YAML, TOML, CSV, XML, HCL, INI, Java properties, and more
- **Path-based organisation** — organise secrets in hierarchical paths for monorepos and microservices
- **Tagging** — tag secrets and filter operations by tag
- **Random secret generation** — generate hex, alphanumeric, base64, base64url, 128-bit, or 256-bit keys on create or update
- **AI Agents** — give Claude Code, Codex, OpenCode and other AI tools access to services and app secrets without the real credentials
- **Multiple auth methods** — browser login from any device, with tokens pinned to the machine; personal access tokens, service account tokens, Agent tokens, and AWS IAM identity auth
- **Multi-user & multi-org** — switch between Phase accounts, orgs and self-hosted instances
- **OS keyring integration** — credentials stored in macOS Keychain, GNOME Keyring, or Windows Credential Manager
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

## AI Agents

Phase AI lets AI coding tools use AWS, GitHub, PostgreSQL, other HTTP APIs and your app secrets without holding the real credentials. The tool gets decoys, and the Phase Interceptor, a local proxy or tunnel, swaps in the real credential as each request leaves your machine. Access is set and approved in the Phase Console.

```bash
phase auth --token-type agent   # log in as an Agent; approve it in your browser
phase ai enable                 # set up your AI tool
phase up                        # read model traffic, so secrets stay out of it (macOS and Linux)
phase ai status                 # check that it works
```

| Tool | Connections | Leak protection |
| --- | --- | --- |
| Claude Code, OpenCode | Every command | Yes |
| Codex | With `phase ai exec -- <command>` | Yes |
| Grok Build (formerly Cursor) | With `phase ai exec -- <command>` | No |
| VS Code Copilot | While `phase up` is on | No |

**Leak protection** replaces secrets the CLI has fetched with placeholders before they reach the model provider. It works while `phase up` is on, or for a tool started with `phase ai run -- <tool>`.

Limits to know about:

- It protects against accidents, not against a tool that sets out to leak a value. Values under 12 characters are not protected.
- Agents are not sandboxed. A tool that runs as your user can read what your user can, including your own Phase login. For an agent you don't trust, use a separate OS user or machine with only an Agent login.
- Masking for a personal login depends on detecting the AI tool, which a tool can prevent. An Agent login is always masked.
- PostgreSQL Connections have no access rules, so use a database user with only the rights the agent needs.

See the [Phase AI docs](https://docs.phase.dev/cli/ai) for setup, access rules and troubleshooting.

## Development

### Prerequisites

- [Go](https://go.dev/dl/) 1.26 or later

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

To build against a local copy of the [Phase Go SDK](https://github.com/phasehq/golang-sdk), add a `replace` line to `src/go.mod`:

```go
replace github.com/phasehq/golang-sdk/v2 => /path/to/your/golang-sdk
```
