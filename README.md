# bouncer

Local capability-enforcing MCP gateway for AI coding agents (`v0.1.1`).

> **Pre-release (`v0.1.1` / `v0.1.0`):** Active security hardening is in progress. Do not rely on this build as an unattended isolation boundary yet; see the Security Model section below.

`bouncer` runs on `127.0.0.1` between your AI coding harnesses (OpenCode, Claude Code, Codex, Cursor, or local scripts) and upstream MCP servers (Streamable HTTP and supervised local `stdio` subprocesses) as a single credential chokepoint — enforcing per-grant provider and tool allowlists, `readonly` / `shadow` / `live` write controls with ordered per-provider/tool policy rules, OAuth 2.1 + PKCE + DCR with single-flight token refresh, on-disk daily-rotating JSONL audit logs, and OS-backed secret storage.

- **One login, every harness:** Authenticate once per upstream MCP server and hand each harness its own named persistent `/mcp/<grant_token>` URL — no raw OAuth tokens or API keys stored in agent configs.
- **Graduated write safety:** Run grants in `readonly`, `shadow` (dry-run write receipts without mutating upstream), or `live` mode — including mixed per-provider/tool rules on a single grant (e.g. `linear__*=live`, `slack__*=readonly`) — and switch modes, provider scopes, or tool allowlists live in the local Web UI or CLI without restarting harnesses.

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

2. **Start the gateway (listens on `http://127.0.0.1:8090` and `~/.local/state/databeets/bouncer.sock`):**

```bash
bouncer serve
```

`bouncer serve` **blocks in the foreground** — keep it running in this terminal and run subsequent commands in a second terminal (or run it in the background with `brew services start databeets/tap/bouncer`). Startup output prints the listening URL, Unix socket path, and management hints — it **never** prints the admin secret or raw grant tokens, does **not** mint an anonymous fallback grant, and does **not** auto-open a browser.

3. **Create a named persistent grant for each coding harness** (prints JSON containing the one-time `token` and `mcp_url`; defaults to `--allow "*"`, `--allow-provider "*"`, `--mode` from `bouncer.toml` (`shadow`), and `--no-expiry`):

```bash
bouncer grant add claude-code --mode shadow --allow "linear__list_*,linear__get_*"
bouncer grant add opencode --mode readonly
bouncer grant add mixed-dev --mode shadow --policy-rule "linear__*=live" --policy-rule "slack__*=readonly"
```

4. **Open the authenticated Web UI (optional; requires `bouncer serve` to be running):**

```bash
bouncer ui
```

`bouncer ui` connects to the running server over the local Unix domain socket (`~/.local/state/databeets/bouncer.sock`, exiting `1` if `bouncer serve` is not running), mints a 60-second single-use login link, and opens the dashboard signed in via a **zero-cookie** `sessionStorage` + `Authorization: Bearer` session (12-hour lifetime, scoped strictly to origin and port). You can also add providers, switch grant modes, edit policy rules, and inspect audit logs directly in the UI.

5. **Connect your coding agent** using the `mcp_url` from `bouncer grant add`:

```bash
# OpenCode
opencode mcp add bouncer --url http://127.0.0.1:8090/mcp/cap_...

# Claude Code
claude mcp add --transport http bouncer http://127.0.0.1:8090/mcp/cap_...
```

## Core Features

- **Always-namespaced tool names (`<provider>__<tool>`):** Every upstream tool is always exposed as `<provider>__<tool>` (e.g. `linear__list_issues`, `github__get_issue`). Adding or removing a provider never renames another provider's tools and structurally prevents cross-provider tool shadowing. Provider names must match `^[a-z0-9]+(-[a-z0-9]+)*$` (1–64 chars: lowercase letters, digits, single hyphens; no underscores, no `_admin`, and no reserved secret keywords).
- **Per-grant provider scoping, tool allowlists & mixed policy rules:**
  - Restrict any grant to specific upstream providers (`--allow-provider linear,github`; defaults to `*`) and `<provider>__<tool>` glob patterns (`--allow "linear__list_*,*__get_*"`; defaults to `*`). Scoped grants only query allowed upstreams on `tools/list` (single-flight parallel discovery with a 60s per-provider TTL cache, stale-while-revalidate background refresh, `5s → 15s → 60s` failure backoff, and a 15s negative cache for unknown tool names).
  - Layer ordered **per-provider / per-tool policy rules** (`--policy-rule "GLOB=MODE"` / `policy_rules` in API & Web UI, evaluated first-match-wins over exposed `<provider>__<tool>` names with modes `readonly | shadow | live | deny`, falling back to the grant's default `mode`). For example, a single grant can run `linear__*=live`, `github__*=shadow`, and `slack__*=readonly` on one `/mcp/<token>` URL.
- **Named persistent grants + ephemeral API grants (no fallback grant):**
  - Create one lasting grant per harness with `bouncer grant add <name>` (stored as SHA-256 hashes in `0600` `~/.config/databeets/bouncer-grants.json`, no expiry by default via `--no-expiry`, live mode switching via `grant mode`, token rotation via `grant rotate`, revocation via `grant revoke`).
  - `bouncer serve` never mints an anonymous fallback grant (and `--grant-token` has been removed). Short-lived ephemeral grants created via `POST /admin/grants` (`persistent: false`) default to `900s` in memory and are pruned after expiry.
  - Each grant records sanitized self-reported `last_seen_at` and `last_seen_client` (from MCP `initialize` `clientInfo` / `User-Agent`, debounced to disk every 30s).
- **Per-grant execution modes (`readonly` | `shadow` | `live`):**
  - `readonly` hides write tools from `tools/list` and denies write calls as an MCP tool error result (`isError: true`).
  - `shadow` lets reads pass through, strips `outputSchema` from write tools in `tools/list`, and intercepts write calls with a plain-language dry-run text receipt (`[SHADOW MODE] Intercepted write tool ...`, `isError: false`, no `structuredContent`) without touching upstream.
  - `live` forwards allowlisted reads and writes upstream.
  - Switch modes, toggle provider pills, edit tool allowlists and `policy_rules` inline, or rotate/revoke grants live from the Web UI, CLI (`bouncer grant mode`), or `PATCH /admin/grants/<name_or_id>` (persisted automatically for named grants and immediately broadcast via `notifications/tools/list_changed`).
- **Fail-closed 6-step read/write classification** (re-evaluated live against current provider policy on every `tools/call`):
  1. Provider `write_tools` globs (`fnmatchcase`) → **write** (`config:write_tools`) — wins over everything.
  2. Provider `read_tools` globs (`fnmatchcase`) → **read** (`config:read_tools`).
  3. `annotations.destructiveHint === true` → **write** (`annotation:destructiveHint`).
  4. When `trust_annotations = true` *(default)*: `annotations.readOnlyHint === true` → **read** (`annotation:readOnlyHint`); `annotations.readOnlyHint === false` → **write** (`annotation:readOnlyHint=false`).
  5. When `name_heuristic = true` *(opt-in; default `false`)*: ASCII-only word-boundary check across snake_case/kebab-case/camelCase tokens (non-ASCII fails closed; any write verb → **write**; leading read verb → **read**).
  6. Default → **write** (`default:fail_closed`).
  - Every discovered tool's classification and reason are surfaced in `/admin/overview` and the Web UI's collapsible `Tools (N)` drawer.
- **Supervised `stdio` upstreams:** Run local MCP servers behind the same grant, policy, redaction, and audit layer via `bouncer provider add <name> --transport stdio --command <bin> [--arg ...] [--env KEY=VAL] [--cwd ...]`. Managed with lazy startup, minimal allowlisted base environment + Keychain/store secret injection via env, bounded secret-scrubbed stderr ring buffer, exponential crash-restart backoff (`0.25s → 5s`, resetting after 10s healthy), and `notifications/tools/list_changed` + `notifications/cancelled` forwarding.
- **Full OAuth 2.1 + PKCE + DCR lifecycle:** Automatic RFC 9728 Protected Resource Metadata (validating `resource` against the canonical MCP URL, or origin for root PRM, and always sending RFC 8707 `resource`), RFC 8414 / OIDC Authorization Server Metadata (exact issuer check, no multi-tenant root fallback, RFC 9207 `iss` callback check with opt-in `allow_missing_iss = true`), required PKCE `S256` verification (overrideable per provider via `allow_unverified_pkce = true`), RFC 7591 Dynamic Client Registration (`application_type: "native"`), single-flight token refresh across concurrent calls (updating in-memory state first, never adopting stale stored records while `save_pending` is set, and retrying failed saves in a background worker with backoff + shutdown flush), best-effort RFC 7009 token revocation on logout/removal, and atomic versioned chunking (`chunked:v2:<ver>:<N>:<sha256>`) for large macOS Keychain records.
- **MCP protocol & status codes:**
  - Streamable HTTP JSON-RPC 2.0 (`POST /mcp` with Bearer token or `POST /mcp/<grant_token>`, supporting JSON and `text/event-stream` SSE-framed upstream replies; the deprecated HTTP+SSE transport is not supported).
  - Negotiates MCP protocol versions `2025-11-25` *(default)*, `2025-06-18`, `2025-03-26`, and `2024-11-05`, validates optional `MCP-Protocol-Version` headers (`400` if unsupported), returns a random `Mcp-Session-Id` (`sess_...`), advertises `capabilities.tools.listChanged: true`, and streams `notifications/tools/list_changed` on `GET /mcp` / `GET /mcp/<grant_token>`.
  - **MCP tool results vs. JSON-RPC error codes:**
    - `tools/call` policy denials, `needs-auth`, and upstream execution/transport failures return HTTP `200` with an MCP tool result (`{"content": [{"type": "text", "text": "..."}], "isError": true}`) so models can adapt cleanly.
    - Missing, invalid, revoked, or expired grants return HTTP `401` with JSON-RPC `-32001` (`WWW-Authenticate: Bearer`).
    - Unknown tools or invalid `tools/call` parameters return JSON-RPC `-32602`.
    - Malformed JSON / requests / unknown methods / internal errors return JSON-RPC `-32700`, `-32600`, `-32601`, or `-32603`.
    - Upstream transport error envelopes (where JSON-RPC errors apply rather than `tools/call` `isError` results) use `-32005`.
- **On-disk daily-rotating `0600` JSONL audit log:** Persists redacted audit entries to `~/.config/databeets/audit/audit-YYYY-MM-DD.jsonl` (UTC daily rotation, `0600` files, 30-day default retention via `--audit-retention-days`, `fcntl.flock`, reloads newest 2,000 entries on startup while skipping corrupt lines). Queryable via `bouncer audit`, `GET /admin/audit`, and the Web UI with `grant`, `provider`, `tool` (exact or glob), `decision`, `run_id`, `workflow`, `lane`, and `limit` filters.
- **Built-in zero-dependency, zero-cookie Web UI (`bouncer ui`):** Authenticated via `sessionStorage` + `Authorization: Bearer` (12-hour TTL; zero cookies; zero secrets embedded in HTML). Features a compact 1-per-row provider list with collapsible `Scopes (N)` and `Tools (N)` drawers, inline `policy_rules` & allowlist editing, 60-second auto-clearing minted/rotated grant URL banners, `System | Light | Dark` theme switcher, and live audit filtering.
- **Optional TLS (`--tls-cert` / `--tls-key`):** Enable native TLS 1.2+ on `bouncer serve` (or via `server.tls_cert` / `server.tls_key` in `bouncer.toml`) for `mkcert` or `tailscale cert` setups.

## Configuration (`~/.config/databeets/bouncer.toml`)

Override the config path with `--config <path>` or `BOUNCER_CONFIG` (otherwise honors `XDG_CONFIG_HOME`). **Secrets are forbidden anywhere in `bouncer.toml`** — the loader recursively inspects the entire TOML tree (normalizing camelCase, hyphens, spaces, and mixed case such as `clientSecret`, `accessToken`, `client-secret`, or `"api key"`) and refuses 11 forbidden secret keys (`token`, `access_token`, `refresh_token`, `client_secret`, `api_key`, `apikey`, `secret`, `password`, `authorization`, `bearer`, `private_key`).

```toml
[server]
host = "127.0.0.1"
port = 8090
owner = "local"
mode = "shadow"                # default mode for `bouncer grant add` (readonly | shadow | live)
ttl = 3600                     # default server TTL setting (named grants default to no expiry)
allow = ["*"]                  # default tool allowlist config value (`grant add` defaults to ["*"])
allow_providers = ["*"]        # default provider allowlist config value (`grant add` defaults to ["*"])
allow_dynamic_providers = true # set false or pass --no-dynamic-providers to lock down
# socket_path = "~/.local/state/databeets/bouncer.sock"  # override Unix IPC socket (or BOUNCER_SOCKET)
# audit_dir = "~/.config/databeets/audit"                # override rotating JSONL audit directory
audit_retention_days = 30      # daily JSONL retention (0 disables pruning)
# tls_cert = "/path/to/cert.pem"                         # optional TLS cert (requires tls_key)
# tls_key = "/path/to/key.pem"                           # optional TLS key (requires tls_cert)

[providers.linear]
url = "https://mcp.linear.app/mcp"
auth = "oauth"
# client_id = "..."            # optional pre-registered OAuth client ID (skip DCR)
scope = "read write"
# resource = "https://mcp.linear.app/mcp"  # optional RFC 8707 resource override
# read_tools = ["list_*", "get_*"]         # optional upstream tool globs forced read-only
# write_tools = ["delete_*"]               # optional upstream tool globs forced write (highest precedence)
# trust_annotations = true                 # default true; set false to ignore readOnlyHint
# name_heuristic = false                   # default false; opt-in ASCII word-boundary fallback
# allow_unverified_pkce = false            # default false; set true only for legacy AS without PKCE metadata
# allow_missing_iss = false                # default false; set true if AS advertises iss but omits it on callback

[providers.github]
url = "https://api.githubcopilot.com/mcp"
auth = "static"
auth_header = "Authorization"
auth_scheme = "Bearer"         # use "" for raw headers like X-API-Key

[providers.local-fs]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
# cwd = "/path/to/workdir"
# env = { NODE_ENV = "production" }        # non-secret env only; secrets come from Keychain/store
auth = "static"
```

## CLI Reference

When a local `bouncer serve` instance is running, CLI `ui`, `status`, `reload`, `audit`, `grant *`, `provider add/remove`, and `auth login/refresh/set/logout` commands communicate exclusively over the local **Unix domain socket** (`~/.local/state/databeets/bouncer.sock` in a `0700` directory; override with `--socket-path` or `BOUNCER_SOCKET`). The CLI **never** sends the admin secret over TCP and **only** falls back to offline disk/store mutations when no server is listening (`FileNotFoundError` / `ConnectionRefusedError`) — never on timeouts or errors.

### Open the Web UI, check status, reload config & query audit (`ui`, `status`, `reload`, `audit`)

```bash
bouncer ui                                    # mints a 60s single-use login link and opens your browser (requires serve)
bouncer ui --no-browser                       # prints the single-use login URL instead

bouncer status                                # prints live JSON readiness & per-provider health (exits 1 if offline)
bouncer reload                                # live-reloads bouncer.toml without dropping active credentials (same as SIGHUP)

bouncer audit --limit 50                      # queries running server or falls back to on-disk JSONL audit dir when offline
bouncer audit --grant claude-code --provider linear --tool "linear__*" --decision shadowed
```

### Manage named persistent grants (`grant`)

```bash
# Create named persistent grants (prints JSON with one-time token & mcp_url; defaults to --allow "*", --allow-provider "*", --no-expiry)
bouncer grant add claude-code --mode shadow --allow "linear__list_*,linear__get_*"
bouncer grant add opencode --mode readonly --allow-provider linear,github --no-expiry
bouncer grant add mixed-dev --mode shadow --policy-rule "linear__*=live" --policy-rule "slack__*=readonly"
bouncer grant add ci-run --mode readonly --ttl 900 --allow "*__get_*"

# Inspect, switch mode, rotate, and revoke grants (raw tokens are never returned by list)
bouncer grant list
bouncer grant mode claude-code live           # live-switch default enforcement mode (readonly | shadow | live)
bouncer grant rotate claude-code              # replaces token hash; prints JSON with new one-time token & mcp_url
bouncer grant revoke claude-code              # revokes active grant and returns its real grant_id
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

# Supervised local stdio upstream MCP server
bouncer provider add local-fs --transport stdio --command npx \
  --arg -y --arg @modelcontextprotocol/server-filesystem --arg /tmp --env NODE_ENV=production

# Configure per-provider classification & OAuth overrides
bouncer provider add internal --url https://mcp.lan.example/mcp --auth static \
  --read-tools "list_*,get_*" --write-tools "delete_*,run_*" --no-trust-annotations --token-stdin

# Inspect and remove providers
bouncer provider list
bouncer provider remove linear                # removes config entry + best-effort RFC 7009 revoke + deletes credentials
bouncer provider remove linear --keep-credentials
```

### Manage credentials (`auth`)

```bash
bouncer auth login linear                     # uses URL/settings from bouncer.toml (or pass --url); reloads live server
printf '%s' "$CLIENT_SECRET" | bouncer auth login slack --client-id "$CLIENT_ID" --client-secret-stdin
bouncer auth refresh linear                   # delegates to running server's single-flight lock (or cross-process lock if offline)
bouncer auth status linear                    # non-secret status (expiry, scopes, refreshable)
printf '%s' "$TOKEN" | bouncer auth set github --token-stdin
bouncer auth logout linear                    # notifies live server first: best-effort RFC 7009 revoke + atomic store delete
```

### Run the gateway (`serve`)

```bash
bouncer serve                                 # blocks in foreground; loads bouncer.toml + bouncer-grants.json + Keychain/file store
bouncer serve --host 127.0.0.1 --port 8090
bouncer serve --provider linear=https://mcp.linear.app/mcp --owner local
bouncer serve --upstream-timeout 30 --quiet   # adjust upstream timeout (s) or mute per-request stderr logs
bouncer serve --socket-path ~/.local/state/databeets/bouncer.sock
bouncer serve --audit-dir ~/.config/databeets/audit --audit-retention-days 30
bouncer serve --tls-cert ./localhost.pem --tls-key ./localhost-key.pem
bouncer serve --no-dynamic-providers          # disable POST/DELETE /admin/providers at runtime
bouncer serve --no-config                     # ephemeral run (in-memory admin secret; disables default config/socket/grants/audit paths)
bouncer serve --grants-file /path/to/grants.json --token-store file --token-file /path/to/tokens.json
bouncer serve --keychain-service databeets.bouncer
bouncer serve --allow-remote-bind --host 0.0.0.0  # explicitly opt in to non-loopback bind (refused by default)
```

Send `SIGHUP` to `bouncer serve` (or run `bouncer reload`) to re-read `bouncer.toml` live without dropping active credentials or restarting harnesses.

## HTTP & Unix Socket Endpoints

- **Agent data plane (`/mcp`, `/mcp/<grant_token>`):**
  - `POST /mcp` (`Authorization: Bearer <cap_token>`) or `POST /mcp/<grant_token>` — Streamable HTTP JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`, plus `notifications/cancelled` forwarded to stdio upstreams with `202`). Validates optional `MCP-Protocol-Version` header and rejects non-loopback `Origin` headers.
  - `GET /mcp` / `GET /mcp/<grant_token>` — authenticated SSE stream delivering `notifications/tools/list_changed` events (with 15s keepalive comments).
  - `DELETE /mcp` / `DELETE /mcp/<grant_token>` — `204 No Content`.
- **Readiness & health:**
  - `GET /health` — returns `200` with `status` (`ok` | `warning` | `needs_auth`), `version`, per-provider readiness (`status`, `needs_auth`, `tools_count`, `save_pending`, `has_discovery_error`, stdio `running`/`restart_count`), `audit` stats, and `grants_load_error` (zero secrets).
- **Admin & Web UI (Unix socket `~/.local/state/databeets/bouncer.sock`, OR loopback-only with Bearer admin secret / 12h Bearer UI session token; zero cookies):**
  - `GET /` — SPA dashboard shell with zero embedded secrets (unauthenticated browser shows sign-in gate).
  - `GET /login?code=...` — `302` redirect to `/#code=...` (`404` when UI is disabled).
  - `POST /admin/ui/login-code` *(Unix socket or Bearer admin secret only; rejects UI session tokens with `403`)* — mints a 60s single-use UI login link.
  - `POST /admin/session/exchange` *(strict same-origin loopback)* — atomically consumes the 60s code and returns a 12-hour Bearer UI session token (`session_token`) stored by the SPA in `sessionStorage`.
  - `POST /admin/logout` — revokes the current UI session token.
  - `POST /admin/reload` — live-reloads `bouncer.toml` without dropping active credentials.
  - `GET /admin/overview`, `GET /admin/health` — live providers, tool classifications, credential health (`save_pending`, `discovery_error`), grants, and recent audit events.
  - `GET /admin/grants`, `POST /admin/grants`, `PATCH /admin/grants/<name_or_id>`, `POST /admin/grants/<name_or_id>/rotate`, `DELETE /admin/grants/<name_or_id>`.
  - `POST /admin/providers`, `DELETE /admin/providers/<provider>?keep_credentials=1`.
  - `POST /admin/providers/<provider>/oauth/start`, `POST /admin/providers/<provider>/refresh`, `POST /admin/providers/<provider>/reload`, `POST /admin/providers/<provider>/credentials` *(Unix socket or Bearer admin secret only)*.
  - `GET /admin/audit` — query filters: `grant`, `provider`, `tool`, `decision`, `run_id`, `workflow`, `lane`, `limit`.
  - `GET /oauth/callback` — loopback OAuth 2.1 callback (`state` + RFC 9207 `iss` verified; server-side single-use flash banner via `GET /admin/oauth-flash/<flash_id>`).

## Security Model

- **Zero-cookie Web UI & Unix socket IPC:** The admin secret lives in the credential store (`_admin`) and is never printed at startup, embedded in HTML/API responses, or sent over TCP by the CLI. Local CLI tools connect over `0600` `~/.local/state/databeets/bouncer.sock` inside a `0700` state directory. Browser UI sessions use a 60-second single-use login code exchanged via strict same-origin `POST /admin/session/exchange` for a 12-hour Bearer session token held in `sessionStorage` (scoped by origin + port so another loopback port can never capture it). Cookie-only requests always receive `401`, and session-authenticated mutations require a strict same-origin `Origin` header.
- **Write-only secrets & fast single-pass scrubbing:** Tokens, API keys, refresh tokens, and client secrets are accepted only via stdin (`--token-stdin`, `--client-secret-stdin`), OAuth callback, or cleared Web UI password inputs — never in CLI `argv`, never written to `bouncer.toml`, and never returned by list/overview/health/audit endpoints. A single-pass Wu-Manber multi-pattern redactor scrubs literal (≥8 chars), URL-encoded, base64-encoded, and Bearer-shaped secrets from upstream responses, error messages, and audit entries without rewriting dict keys or holding grant tokens in the secret set.
- **Connect-time DNS/IP pinning & redirect protection:** Upstream URLs are resolved at connect time, every resolved IP is validated against link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `instance-data`, etc.), unspecified (`0.0.0.0`, `::`), multicast, and reserved ranges, and the HTTP/HTTPS connection pins directly to the validated IP while preserving `Host` and TLS SNI (blocking DNS rebinding TOCTOU). Admin-entered provider URLs allow `https://` to public or private RFC1918/ULA LAN hosts (`http://` is loopback-only). Upstream-discovered OAuth metadata and endpoints block private RFC1918/ULA and CGNAT IPs, require `https://` outside loopback, and permit loopback endpoints only when the MCP URL itself is loopback. All HTTP 3xx redirects and system proxies (`ProxyHandler({})`) are disabled.
- **HTTP, smuggling & worker-pool hardening:** Loopback bind enforced by default (`--allow-remote-bind` required otherwise); strict loopback `Host` header check; cross-origin `Origin` headers rejected on `/mcp` and `/admin/*`; any `Transfer-Encoding` header or duplicate/invalid `Content-Length` is rejected and any response leaving unread request bytes closes the connection; 5s wall-clock header read deadline, prompt keep-alive shutdown, dedicated 16-worker Unix admin pool isolated from the 64-worker HTTP pool, total upstream call deadline covering connect/headers/body, and hard 4 MiB response cap; HTML served with per-request nonce CSP, `X-Frame-Options: DENY`, and zero `innerHTML`.
- **Locked-down provider registry:** Pass `--no-dynamic-providers` (or set `allow_dynamic_providers = false` in `bouncer.toml`) to disable runtime `POST/DELETE /admin/providers` mutations while keeping OAuth reconnects for pre-configured providers.
- **Local macOS / same-user threat boundary (honest limit):** On a single-user workstation, any **unsandboxed** process running as your OS user can still invoke `/usr/bin/security` to read macOS Keychain items created by `security`, connect to `~/.local/state/databeets/bouncer.sock`, or read `~/.config/databeets/bouncer-tokens.json` (`0600`) directly. Therefore, Bouncer is a **hard security boundary** for **sandboxed agents** (containers, VMs, or restricted sandboxes holding only a scoped grant token) and a **guardrail against accidental writes and mistakes** for unsandboxed local agents.

## Credential Storage & Companion Apps / Roadmap

**Today (local-first):**
- **macOS:** Credentials and the `_admin` secret are stored in **macOS Keychain** (`databeets.bouncer`, override via `--keychain-service`) via stdin-only `/usr/bin/security -i` (never passed in process `argv`), with atomic versioned chunking (`chunked:v2:<ver>:<N>:<sha256>` across `<account>#v<ver>#c0..N-1` items, each prefixed with `b64:`) verified against the real `/usr/bin/security` tool in an isolated throwaway keychain.
- **Linux / fallback:** `--token-store auto` falls back to a private `0600` JSON file (`~/.config/databeets/bouncer-tokens.json`, or `--token-file <path>`) protected with `fcntl.flock` and atomic writes. Suitable for a single-user laptop or encrypted dev VM, **not** intended as a production cloud secret store.
- **Persistent named grants:** Single-owner file (`~/.config/databeets/bouncer-grants.json`, or `--grants-file <path>`, `0600`, `fcntl.flock`, atomic replace) storing SHA-256 token hashes only.
- **Companion macOS menubar app (`bouncer-mac` / `Bouncer.app`, local build):** A native Swift 6 / macOS 14+ `LSUIElement` menubar app lives locally in `~/repos/databeets/bouncer-mac/` (not yet published as a Homebrew cask). It speaks directly over `~/.local/state/databeets/bouncer.sock` with zero third-party dependencies for 1-click `RO | Shadow | Live` grant switching, provider health & OAuth refresh, opening the Web UI, and `brew services` start/restart.

**Planned next:**
- Publish `bouncer-mac` (`Bouncer.app`) with Developer ID code signing for tighter macOS Keychain ACL isolation.
- Full upstream HTTP SSE response streaming pass-through (beyond current buffered SSE replies and `stdio` cancellation forwarding), `DELETE /mcp` upstream session teardown, and `tools/list` cursor pass-through.
- OAuth client reuse / Client ID Metadata Documents (CIMD) and `403 insufficient_scope` step-up handling.
- Comment-preserving TOML updates for hand-edited `bouncer.toml` files.
- Remote / EC2 deployment mode with pluggable cloud secret backends (AWS Secrets Manager / SSM Parameter Store via IAM role, GCP Secret Manager, or KMS-encrypted stores) and multi-owner isolation.

## Development & Tests

```bash
# Run without installing
uv run bouncer --help

# Run the self-contained end-to-end demo & benchmark
uv run python -m bouncer.demo

# Run the full unit test suite
uv run python -m unittest discover -s tests -t . -v
```
