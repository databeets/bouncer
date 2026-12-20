# bouncer

Local capability-enforcing MCP gateway for AI coding agents.

`bouncer` runs on `127.0.0.1` between your AI coding harnesses (OpenCode, Claude Code, Codex, Cursor, or local scripts) and upstream Streamable HTTP MCP servers as a single credential chokepoint — enforcing per-grant provider and tool allowlists, `readonly` / `shadow` / `live` write controls, OAuth 2.1 + PKCE + DCR with single-flight token refresh, and OS-backed secret storage.

- **One login, every harness:** Authenticate once per upstream MCP server and hand each harness its own named persistent `/mcp/<grant_token>` URL — no raw OAuth tokens or API keys stored in agent configs.
- **Graduated write safety:** Run grants in `readonly`, `shadow` (dry-run write receipts without mutating upstream), or `live` mode, and switch modes, provider scopes, or tool allowlists live in the local Web UI without restarting harnesses.

**Pure Python 3.11+ stdlib only — zero external runtime dependencies.**

![Bouncer MCP Gateway Architecture](docs/bouncer-architecture.png)

## Install & Quickstart

### Homebrew (macOS / Linuxbrew)

```bash
brew tap databeets/tap
brew install databeets/tap/bouncer

# Optional: run as a background launchd service on 127.0.0.1:8090
mkdir -p ~/.local/state/databeets/logs
brew services start databeets/tap/bouncer
```

### `uv` (from GitHub or a local checkout)

```bash
# Install directly from GitHub
uv tool install git+https://github.com/databeets/bouncer.git

# Or install editable from a local checkout
uv tool install --editable .

# Or run directly from the repo without installing
uv run bouncer --help
```

1. **Add an upstream MCP provider and sign in via OAuth 2.1:**

```bash
bouncer provider add linear --url https://mcp.linear.app/mcp --login
```

2. **Start the gateway (defaults to `shadow` mode on `http://127.0.0.1:8090`):**

```bash
bouncer serve
```

`bouncer serve` prints the listening URL and management commands — it **never** prints the admin secret or raw grant tokens and does **not** auto-open a browser.

3. **Open the authenticated Web UI (optional):**

```bash
bouncer ui
```

`bouncer ui` reads the admin secret from your credential store, mints a 60-second single-use login link, and opens the dashboard signed in via an `HttpOnly; SameSite=Strict` session cookie. You can also add providers directly in the UI via **+ Add Provider**.

4. **Create a named persistent grant for each coding harness** (raw token is shown once):

```bash
bouncer grant add claude-code --mode shadow --allow "linear__list_*,linear__get_*"
bouncer grant add opencode --mode readonly --allow "*"
```

5. **Connect your coding agent** using the printed `/mcp/<grant_token>` URL:

```bash
# OpenCode
opencode mcp add bouncer --url http://127.0.0.1:8090/mcp/cap_...

# Claude Code
claude mcp add --transport http bouncer http://127.0.0.1:8090/mcp/cap_...
```

## Core Features

- **Always-namespaced tool names (`<provider>__<tool>`):** Every upstream tool is always exposed as `<provider>__<tool>` (e.g. `linear__list_issues`, `github__get_issue`). Adding or removing a provider never renames another provider's tools and structurally prevents cross-provider tool shadowing. Provider names match `^[a-z0-9][a-z0-9_-]{0,63}$` and cannot contain `__`.
- **Per-grant provider & tool scoping (`allowed_providers` + `allowed_tools`):** Restrict any grant to specific upstream providers (`--allow-provider linear,github`) and `<provider>__<tool>` glob patterns (`--allow "linear__list_*,*__get_*"` or `*`). Scoped grants only query allowed upstreams on `tools/list` (parallel discovery with a 60s per-provider TTL cache; stale cache fallback on upstream errors) and hard-deny disallowed providers or tools on `tools/call` (HTTP `200`, JSON-RPC `-32003`).
- **Named persistent grants + ephemeral run grants:**
  - Create one lasting grant per harness with `bouncer grant add <name>` (stored as SHA-256 hashes in `0600` `~/.config/databeets/bouncer-grants.json`, no expiry by default, rotated via `grant rotate`, revoked via `grant revoke`).
  - When persistent grants exist, `bouncer serve` loads them and does not mint an anonymous grant. When none exist, `serve` mints a fallback in-memory grant with `server.ttl` (default `3600s`). Ephemeral grants created via `POST /admin/grants` (`persistent: false`) default to `900s` in memory and are pruned after expiry.
  - Each grant tracks self-reported `last_seen_at` and `last_seen_client` (from MCP `initialize` `clientInfo` / `User-Agent`).
- **Per-grant execution modes (`readonly` | `shadow` | `live`):**
  - `readonly` hides write tools from `tools/list` and hard-denies write calls (HTTP `200`, JSON-RPC `-32003`).
  - `shadow` lets reads pass through while intercepting writes and returning a structured dry-run receipt (`{"shadow": true, "would_have_called": ...}`) without touching upstream.
  - `live` forwards allowlisted reads and writes upstream.
  - Switch modes, toggle provider pills, edit tool allowlists inline, or rotate/revoke grants live from the Web UI or `PATCH /admin/grants/<name_or_id>` (persisted automatically for named grants).
- **Fail-closed 6-step read/write classification:** Evaluated per upstream tool name in exact precedence order:
  1. Provider `write_tools` globs (`fnmatchcase`) → **write** (`config:write_tools`) — wins over everything.
  2. Provider `read_tools` globs (`fnmatchcase`) → **read** (`config:read_tools`).
  3. `annotations.destructiveHint === true` → **write** (`annotation:destructiveHint`).
  4. When `trust_annotations = true` *(default)*: `annotations.readOnlyHint === true` → **read** (`annotation:readOnlyHint`); `annotations.readOnlyHint === false` → **write** (`annotation:readOnlyHint=false`).
  5. When `name_heuristic = true` *(opt-in; default `false`)*: word-boundary check across snake_case/kebab-case/camelCase tokens (any write verb → **write**; leading read verb → **read**).
  6. Default → **write** (`default:fail_closed`).
  - Every discovered tool's classification and reason are surfaced in `/admin/overview` and the Web UI provider cards.
- **Full OAuth 2.1 + PKCE + DCR lifecycle:** Automatic RFC 9728 Protected Resource Metadata (validating `resource` against the canonical MCP URL and always sending RFC 8707 `resource`), RFC 8414 / OIDC Authorization Server Metadata (exact issuer check, no multi-tenant root fallback, RFC 9207 `iss` callback check), required PKCE `S256` verification (overrideable per provider via `allow_unverified_pkce = true`), RFC 7591 Dynamic Client Registration (`application_type: "native"`), single-flight token refresh across concurrent calls (updating in-memory state first so transient store write failures never lose rotated tokens), and transparent chunking for large Keychain records.
- **Transport & status codes:** Streamable HTTP JSON-RPC 2.0 (`POST /mcp` with Bearer token or `POST /mcp/<grant_token>`, supporting JSON and `text/event-stream` SSE-framed upstream replies; the deprecated HTTP+SSE transport is not supported). `initialize` returns a random `Mcp-Session-Id` (`sess_...`). Missing, invalid, revoked, or expired grants return HTTP `401` with JSON-RPC `-32001`; policy denials return HTTP `200` with JSON-RPC `-32003`; providers requiring re-authentication return HTTP `200` with JSON-RPC `-32004`.
- **Built-in zero-dependency Web UI (`bouncer ui`):** Session-cookie authenticated dashboard (unauthenticated `GET /` shows a static sign-in gate). Manage providers (OAuth Auto/DCR, OAuth App Credentials, Static Token/API Key), run browser OAuth flows, trigger token refreshes, inspect tool classifications, create/switch/edit/rotate/revoke grants live, toggle `System | Light | Dark` theme, and inspect the in-memory audit log (up to 2,000 entries ring buffer; newest 100 displayed until on-disk rotating JSONL audit lands).

## Configuration (`~/.config/databeets/bouncer.toml`)

Override the config path with `--config <path>` or `BOUNCER_CONFIG` (otherwise honors `XDG_CONFIG_HOME`). **Secrets are forbidden anywhere in `bouncer.toml`** — the loader recursively inspects the entire TOML tree (including nested tables, lists, and hyphenated/mixed-case variants like `client-secret` or `api-key`) and refuses to load forbidden secret keys (`token`, `access_token`, `refresh_token`, `client_secret`, `api_key`, `apikey`, `secret`, `password`, `authorization`, `bearer`, `private_key`).

```toml
[server]
host = "127.0.0.1"
port = 8090
owner = "local"
mode = "shadow"                # readonly | shadow | live
ttl = 3600                     # fallback ephemeral grant TTL (seconds) when no named grants exist
allow = ["*"]                  # <provider>__<tool> glob patterns, e.g. ["linear__list_*", "*__get_*"]
allow_providers = ["*"]        # optional provider allowlist, e.g. ["linear", "github"]
allow_dynamic_providers = true # set false or pass --no-dynamic-providers to lock down

[providers.linear]
url = "https://mcp.linear.app/mcp"
auth = "oauth"
# client_id = "..."            # optional pre-registered OAuth client ID (skip DCR)
scope = "read write"
# resource = "https://mcp.linear.app/mcp"  # optional RFC 8707 resource override
# read_tools = ["list_*", "get_*"]         # optional upstream tool globs forced read-only
# write_tools = ["delete_*"]               # optional upstream tool globs forced write (highest precedence)
# trust_annotations = true                 # default true; set false to ignore readOnlyHint
# name_heuristic = false                   # default false; opt-in word-boundary fallback
# allow_unverified_pkce = false            # default false; set true only for legacy AS without PKCE metadata

[providers.github]
url = "https://api.githubcopilot.com/mcp"
auth = "static"
auth_header = "Authorization"
auth_scheme = "Bearer"         # use "" for raw headers like X-API-Key
```

## CLI Reference

When a local `bouncer serve` instance is running, CLI `grant`, `provider add/remove`, and `auth login/refresh/set/logout` commands coordinate through the running server's loopback Admin API automatically (so `auth refresh` shares the server's single-flight lock and credential/provider changes apply live without a restart).

### Open the Web UI (`ui`)

```bash
bouncer ui                                    # mints a 60s single-use login link and opens your browser
bouncer ui --no-browser                       # prints the single-use login URL instead
```

### Manage named persistent grants (`grant`)

```bash
# Create named persistent grants (no expiry by default; token printed once)
bouncer grant add claude-code --mode shadow --allow "linear__list_*,linear__get_*"
bouncer grant add opencode --mode readonly --allow-provider linear,github --allow "*"
bouncer grant add ci-run --mode readonly --ttl 900 --allow "*__get_*"

# Inspect, rotate, and revoke grants (raw tokens are never returned by list)
bouncer grant list
bouncer grant rotate claude-code              # replaces token hash; prints new token once
bouncer grant revoke claude-code
```

### Manage providers (`provider`)

```bash
# OAuth 2.1 with RFC 7591 Dynamic Client Registration + immediate login
bouncer provider add linear --url https://mcp.linear.app/mcp --login

# OAuth 2.1 with pre-registered app credentials (client secret via stdin only — never argv)
printf '%s' "$CLIENT_SECRET" | bouncer provider add slack \
  --url https://mcp.slack.example/mcp --client-id "$CLIENT_ID" --client-secret-stdin --login

# Static bearer token or raw API key (via stdin only)
printf '%s' "$API_KEY" | bouncer provider add github \
  --url https://api.githubcopilot.com/mcp --auth static --token-stdin

printf '%s' "$RAW_KEY" | bouncer provider add custom \
  --url https://mcp.example.com/mcp --auth static --auth-header X-API-Key --auth-scheme "" --token-stdin

# Configure per-provider classification overrides
bouncer provider add internal --url https://mcp.lan.example/mcp --auth static \
  --read-tools "list_*,get_*" --write-tools "delete_*,run_*" --no-trust-annotations --token-stdin

# Inspect and remove providers
bouncer provider list
bouncer provider remove linear                # removes config entry + stored credentials
bouncer provider remove linear --keep-credentials
```

### Manage credentials (`auth`)

```bash
bouncer auth login linear                     # uses URL/settings from bouncer.toml (or pass --url); reloads live server
printf '%s' "$CLIENT_SECRET" | bouncer auth login slack --client-id "$CLIENT_ID" --client-secret-stdin
bouncer auth refresh linear                   # delegates to running server's single-flight lock (or store if offline)
bouncer auth status linear                    # non-secret status (expiry, scopes, refreshable)
printf '%s' "$TOKEN" | bouncer auth set github --token-stdin
bouncer auth logout linear                    # deletes stored credentials and evicts from live server
```

### Run the gateway (`serve`)

```bash
bouncer serve                                 # loads bouncer.toml + bouncer-grants.json + Keychain/file store
bouncer serve --host 127.0.0.1 --port 8090 --mode readonly
bouncer serve --provider linear=https://mcp.linear.app/mcp --allow "linear__list_*,linear__get_*"
bouncer serve --allow-provider linear,github  # scope fallback initial grant to specific providers
bouncer serve --ttl 3600 --owner local --workflow interactive --lane proxy
bouncer serve --upstream-timeout 30 --quiet   # adjust upstream timeout (s) or mute per-request stderr logs
bouncer serve --no-dynamic-providers          # disable POST/DELETE /admin/providers at runtime
bouncer serve --no-config                     # ephemeral run (in-memory grants & admin secret, ignores bouncer.toml)
bouncer serve --grants-file /path/to/grants.json --token-store file --token-file /path/to/tokens.json
bouncer serve --keychain-service databeets.bouncer
bouncer serve --allow-remote-bind --host 0.0.0.0  # explicitly opt in to non-loopback bind (refused by default)
```

## HTTP Endpoints

- **Agent data plane (`/mcp`, `/mcp/<grant_token>`):**
  - `POST /mcp` (`Authorization: Bearer <cap_token>`) or `POST /mcp/<grant_token>` — Streamable HTTP JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`). Rejects non-loopback `Origin` headers.
  - `GET /mcp[/<grant_token>]` — `405 Method Not Allowed`.
  - `DELETE /mcp[/<grant_token>]` — `204 No Content`.
- **Liveness:**
  - `GET /health` — returns `200 {"status": "ok"}`.
- **Admin & Web UI (loopback-only, Bearer admin secret or `bouncer_session` cookie):**
  - `GET /` — authenticated dashboard or static sign-in gate.
  - `GET /login?code=...` — exchanges single-use login code for `HttpOnly; SameSite=Strict` session cookie.
  - `POST /admin/ui/login-code` *(Bearer-only)* — mints a 60s single-use UI login link.
  - `POST /admin/logout` — revokes the current UI session cookie.
  - `GET /admin/overview`, `GET /admin/health` — live providers, tool classifications, credential health (`save_pending`, `discovery_error`), grants, and recent audit events.
  - `GET /admin/grants`, `POST /admin/grants`, `PATCH /admin/grants/<name_or_id>`, `POST /admin/grants/<name_or_id>/rotate`, `DELETE /admin/grants/<name_or_id>`.
  - `POST /admin/providers`, `DELETE /admin/providers/<provider>?keep_credentials=1`.
  - `POST /admin/providers/<provider>/oauth/start`, `POST /admin/providers/<provider>/refresh`, `POST /admin/providers/<provider>/reload`, `POST /admin/providers/<provider>/credentials`.
  - `GET /admin/audit` — query filters: `run_id`, `workflow`, `lane`, `decision`, `limit`.
  - `GET /oauth/callback` — loopback OAuth 2.1 callback (`state` + RFC 9207 `iss` verified; server-side single-use flash banner via `GET /admin/oauth-flash/<flash_id>`).

## Security Model

- **Separated admin plane:** The admin secret lives in the credential store (`_admin`), is never printed at startup or embedded in HTML/API responses, and browser sessions are minted only via `bouncer ui` single-use login codes exchanged for an `HttpOnly; SameSite=Strict` cookie. Cookie-authenticated mutating admin requests require a matching same-origin `Origin` header.
- **Write-only secrets & scrubbing:** Tokens, API keys, refresh tokens, and client secrets are accepted only via stdin (`--token-stdin`, `--client-secret-stdin`), OAuth callback, or cleared Web UI password inputs — never in CLI `argv`, never written to `bouncer.toml`, and never returned by list/overview/health/audit endpoints. A compiled redactor scrubs literal, URL-encoded, and base64-encoded secret variants from upstream responses, error messages, and audit entries.
- **Connect-time DNS/IP SSRF & redirect protection:** Upstream URLs are validated at connect time after DNS resolution against link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `instance-data`, etc.), unspecified (`0.0.0.0`, `::`), multicast, and reserved ranges. Admin-entered provider URLs allow `https://` to public or private RFC1918/ULA LAN hosts (`http://` is loopback-only). Upstream-discovered OAuth metadata and endpoints are strictly restricted (no private RFC1918/ULA, CGNAT, or non-explicit loopback IPs; `https://` required outside loopback). All HTTP 3xx redirects are disabled on both MCP and OAuth requests so credentials can never be forwarded to another host.
- **HTTP & browser hardening:** Loopback bind enforced by default (`--allow-remote-bind` required otherwise); loopback `Host` header check blocks DNS rebinding; cross-origin `Origin` headers rejected on `/mcp` and `/admin/*`; ambiguous `Content-Length`/`Transfer-Encoding` framing rejected and early error responses close the connection to prevent keep-alive request smuggling; capped worker threads (64), total upstream call deadline, and hard 4 MiB response cap; HTML served with per-request nonce CSP, `X-Frame-Options: DENY`, and zero `innerHTML`.
- **Locked-down provider registry:** Pass `--no-dynamic-providers` (or set `allow_dynamic_providers = false` in `bouncer.toml`) to disable runtime `POST/DELETE /admin/providers` mutations while keeping OAuth reconnects for pre-configured providers.
- **Local macOS / same-user threat boundary (honest limit):** On a single-user workstation, any **unsandboxed** process running as your OS user can still invoke `/usr/bin/security` to read macOS Keychain items created by `security`, or read `~/.config/databeets/bouncer-tokens.json` (`0600`) directly. Therefore, Bouncer is a **hard security boundary** for **sandboxed agents** (containers, VMs, or restricted sandboxes holding only a scoped grant token) and a **guardrail against accidental writes and mistakes** for unsandboxed local agents. A dedicated code-signed `Bouncer.app` helper is planned for tighter macOS Keychain ACL isolation.

## Credential Storage & Roadmap

**Today (local-first):**
- **macOS:** Credentials and the `_admin` secret are stored in **macOS Keychain** (`databeets.bouncer`) via stdin-only `/usr/bin/security -i` (never passed in process `argv`), with transparent multi-item chunking for large tokens.
- **Linux / fallback:** `--token-store auto` falls back to a private `0600` JSON file (`~/.config/databeets/bouncer-tokens.json`, or `--token-file <path>`) protected with `fcntl.flock` and atomic writes. Suitable for a single-user laptop or encrypted dev VM, **not** intended as a production cloud secret store.
- **Persistent named grants:** Stored as SHA-256 token hashes in `0600` `~/.config/databeets/bouncer-grants.json` (with `fcntl.flock` and atomic replace).

**Planned next:**
- On-disk rotating `0600` JSONL audit log with retention and grant/provider/tool filters (replacing the current in-memory 2,000-entry ring buffer).
- Per-provider mixed modes within a single grant (e.g. `linear: live`, `slack: readonly`, `github: shadow` on one `/mcp/<token>` URL).
- MCP protocol upgrades: `notifications/tools/list_changed` streaming, `isError: true` tool denials, `outputSchema`-safe shadow receipts, and `2025-11-25` version negotiation.
- Remote / EC2 deployment mode with pluggable cloud secret backends (AWS Secrets Manager / SSM Parameter Store via IAM role, GCP Secret Manager, or KMS-encrypted stores) and multi-owner isolation.
- Code-signed macOS `Bouncer.app` menubar helper for tighter Keychain ACL isolation.

## Development & Tests

```bash
# Run without installing
uv run bouncer --help

# Run the self-contained end-to-end demo & benchmark
uv run python -m bouncer.demo

# Run the full unit test suite
uv run python -m unittest discover -s tests -t . -v
```
