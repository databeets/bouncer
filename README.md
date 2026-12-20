# bouncer

Local capability-enforcing MCP gateway for AI coding agents (`v0.1.2`).

> **Pre-release (`v0.1.2` hardening in progress; `v0.1.1` currently published):** Active security hardening against the third-round review is in progress. Do not rely on the currently published `v0.1.1` build as an unattended isolation boundary; see [Security Model](#security-model) below. No new release is published until the high-severity review items are closed and verified.

`bouncer` runs on `127.0.0.1` between your AI coding harnesses (OpenCode, Claude Code, Codex, Cursor, or local scripts) and upstream MCP servers (Streamable HTTP and supervised local `stdio` subprocesses) as a single credential chokepoint — enforcing per-grant provider and tool allowlists, `readonly` / `shadow` / `live` write controls with ordered case-insensitive policy rules, OAuth 2.1 + PKCE + DCR with single-flight token refresh, capped daily-rotating JSONL audit logs, and OS-backed secret storage.

- **One login, every harness:** Authenticate once per upstream MCP server and hand each harness its own named persistent `/mcp/<grant_token>` URL — no raw OAuth tokens or API keys stored in agent configs.
- **Graduated write safety:** Run grants in `readonly`, `shadow` (dry-run write receipts without mutating upstream), or `live` mode — including mixed per-provider/tool rules on a single grant (e.g. `linear__*=live`, `slack__*=readonly`) — and switch modes, provider scopes, or tool allowlists live in the local Web UI, CLI, or `Bouncer.app` without restarting harnesses.

**Pure Python 3.11+ stdlib only — zero external runtime dependencies.**

![Bouncer MCP Gateway Architecture](docs/bouncer-architecture.png)

## Install & Quickstart

### Homebrew (macOS / Linuxbrew)

```bash
brew tap databeets/tap
brew install databeets/tap/bouncer

# Optional: run via Homebrew services (or use `bouncer service install` below)
brew services start databeets/tap/bouncer
```

Do **not** pre-create `~/.local/state/databeets/logs` with `mkdir -p` under a default umask — let Bouncer create `~/.local/state/databeets` at `0700` (and enforce `0600` logs).

### `uv` (fixed build recommended; avoid editable installs for live service)

```bash
# Install a fixed build from GitHub or a local checkout
uv tool install git+https://github.com/databeets/bouncer.git
# or: uv tool install .

# Optional: install and inspect a hardened macOS LaunchAgent (Umask 077, 0600 log in 0700 dir)
bouncer service install --load
bouncer service status

# For development/testing only (do not point a live LaunchAgent at an active dev tree)
uv run bouncer --help
```

1. **Add an upstream MCP provider and sign in via OAuth 2.1 (or paste a token from clipboard):**

```bash
bouncer provider add linear --url https://mcp.linear.app/mcp --login
```

2. **Start the gateway (listens on `http://127.0.0.1:8090` and `~/.local/state/databeets/bouncer.sock`):**

```bash
bouncer serve
```

`bouncer serve` **blocks in the foreground** — keep it running in this terminal and run subsequent commands in a second terminal (or manage it with `bouncer service install --load` / `brew services start databeets/tap/bouncer`). Startup output prints the listening URL, Unix socket path, and management hints — it **never** prints secrets or raw grant tokens, does **not** mint an anonymous fallback grant, and does **not** auto-open a browser.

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

`bouncer ui` connects exclusively over the local Unix domain socket (`~/.local/state/databeets/bouncer.sock`, exiting `1` if `bouncer serve` is not running), mints a 60-second single-use login link, and opens the dashboard signed in via a **zero-cookie** `sessionStorage` + `Authorization: Bearer` session (12-hour lifetime, scoped strictly to origin and port). The Web UI never accepts secrets or `stdio` provider definitions.

5. **Connect your coding agent** using the `mcp_url` from `bouncer grant add`:

```bash
# OpenCode
opencode mcp add bouncer --url http://127.0.0.1:8090/mcp/cap_...

# Claude Code
claude mcp add --transport http bouncer http://127.0.0.1:8090/mcp/cap_...
```

## Core Features

- **Always-namespaced tool names (`<provider>__<tool>`):** Every upstream tool is always exposed as `<provider>__<tool>` (e.g. `linear__list_issues`, `github__get_issue`). Adding or removing a provider never renames another provider's tools and prevents cross-provider tool shadowing. Provider names must match `^[a-z0-9]+(-[a-z0-9]+)*$` (1–64 chars: lowercase letters, digits, single hyphens; no underscores, no `_admin`, and no reserved secret keywords).
- **Per-grant provider scoping, tool allowlists & case-insensitive policy rules:**
  - Restrict any grant to specific upstream providers (`--allow-provider linear,github`; defaults to `*`) and `<provider>__<tool>` glob patterns (`--allow "linear__list_*,*__get_*"`; defaults to `*`). Scoped grants only discover allowed upstreams (`(owner, provider)`-scoped caches with single-flight discovery, 60s TTL, stale-while-revalidate refresh, `5s → 15s → 60s` failure backoff, and a 15s per-grant negative cache for unknown tool names). Tool discovery drops schemas nested deeper than 64 levels rather than failing healthy providers.
  - Layer ordered **per-provider / per-tool policy rules** (`--policy-rule "GLOB=MODE"` / `policy_rules` in API & Web UI, evaluated first-match-wins and **case-insensitively** over `<provider>__<tool>` names with modes `readonly | shadow | live | deny`, falling back to the grant's default `mode`). Policy linting warns on unreachable rules and unprefixed globs.
- **Named persistent grants + ephemeral API grants (single-owner grants file, no fallback grant):**
  - Persistent named grants live in `0600` `~/.config/databeets/bouncer-grants.json` (SHA-256 token hashes only, no expiry by default via `--no-expiry`, shared `grants_store.py` logic used by both server and CLI).
  - While running, `bouncer serve` holds a server-lifetime owner lock (`bouncer-grants.owner.lock`). Offline CLI commands refuse to mutate the grants file while that lock is held and report which server holds it.
  - Name lookups ignore expired grants, reject ambiguous active names, return the real `grant_id`, and never overwrite `revoked: true` with `false`.
  - `bouncer serve` never mints an anonymous fallback grant (`--grant-token` has been removed). Short-lived ephemeral grants created via `POST /admin/grants` (`persistent: false`) default to `900s` in memory and are pruned after expiry.
  - Each grant records sanitized self-reported `last_seen_at` and `last_seen_client` (from MCP `initialize` `clientInfo` / `User-Agent`, debounced to disk every 30s).
- **Per-grant execution modes (`readonly` | `shadow` | `live`):**
  - `readonly` hides write tools from `tools/list` and denies write calls as an MCP tool error result (`isError: true`).
  - `shadow` lets reads pass through, strips `outputSchema` from write tools in `tools/list`, and intercepts write calls with a plain-language dry-run text receipt (`[SHADOW MODE] Intercepted write tool ...`, `isError: false`, no `structuredContent`) without touching upstream.
  - `live` forwards allowlisted reads and writes upstream.
  - Live updates via Web UI, CLI (`bouncer grant mode|allow|update`), or `PATCH /admin/grants/<name_or_id>` persist for named grants and immediately emit `notifications/tools/list_changed` only to affected grants.
- **Fail-closed 6-step read/write classification** (re-evaluated live against current provider policy on every `tools/call`):
  1. Provider `write_tools` globs (`fnmatchcase`) → **write** (`config:write_tools`) — wins over everything.
  2. Provider `read_tools` globs (`fnmatchcase`) → **read** (`config:read_tools`).
  3. `annotations.destructiveHint === true` → **write** (`annotation:destructiveHint`).
  4. When `trust_annotations = true` *(default)*: `annotations.readOnlyHint === true` → **read** (`annotation:readOnlyHint`); `annotations.readOnlyHint === false` → **write** (`annotation:readOnlyHint=false`).
  5. When `name_heuristic = true` *(opt-in; default `false`)*: ASCII-only word-boundary check across snake_case/kebab-case/camelCase tokens (non-ASCII fails closed; any write verb → **write**; leading read verb → **read**).
  6. Default → **write** (`default:fail_closed`).
  - Every discovered tool's classification and reason are exposed by `GET /admin/providers/<provider>/tools` and the Web UI's collapsible `Tools (N)` drawer.
- **Supervised `stdio` upstreams (shared child per provider):**
  - Configured **only** via `bouncer.toml` or `bouncer provider add --transport stdio` over the local Unix socket (never via TCP or the Web UI).
  - Bouncer runs **one shared child process per provider** across grants and **restarts the child whenever the credential owner changes**.
  - Executables are resolved to absolute paths at add time; unset `cwd` defaults to an empty private temp folder. Children start in their own session (`start_new_session=True`) and are torn down with `killpg` (TERM then KILL) so grandchildren cannot linger or hold pipes open. Pipes use `os.read` on raw descriptors.
  - Minimal allowlisted base environment plus Keychain/store secret injection via `secret_env` / `--secret-env VAR=ACCOUNT` (variable name must match `^[A-Z][A-Z0-9_]*_(TOKEN|KEY)$`; secret-like keys in plain `env` are rejected).
  - Cancellation (`notifications/cancelled`) maps `(grant_id, request_id)` to the child's request id so one grant cannot cancel another grant's call, and Bouncer cancels automatically when its own call deadline passes.
- **Full OAuth 2.1 + PKCE + DCR lifecycle:** Automatic RFC 9728 Protected Resource Metadata (validating `resource` against the canonical MCP URL, or origin for root PRM, and always sending RFC 8707 `resource`), RFC 8414 / OIDC Authorization Server Metadata (exact issuer check, no multi-tenant root fallback, RFC 9207 `iss` callback check with opt-in `allow_missing_iss = true`), required PKCE `S256` verification (overrideable per provider via `allow_unverified_pkce = true`), RFC 7591 Dynamic Client Registration (`application_type: "native"`), single-flight token refresh synchronized under both per-`(owner, provider)` lock and cross-process lock (`bouncer-refresh.lock`, `15s` timeout), memory-first persistence with background retry + `0600` recovery file on failure, logout/removal serialized under the refresh lock with best-effort RFC 7009 revocation (same-origin endpoint check, `5s` deadline), and atomic versioned Keychain chunking (`chunked:v2:<ver>:<N>:<sha256>`).
- **MCP protocol & JSON-RPC error codes:**
  - Streamable HTTP JSON-RPC 2.0 (`POST /mcp` with Bearer token or `POST /mcp/<grant_token>`, supporting JSON and `text/event-stream` SSE-framed upstream replies; deprecated HTTP+SSE transport is not supported).
  - Negotiates MCP protocol versions `2025-11-25` *(default)*, `2025-06-18`, `2025-03-26`, and `2024-11-05`, validates optional `MCP-Protocol-Version` headers (`400` if unsupported), returns a random `Mcp-Session-Id` (`sess_...`), advertises `capabilities.tools.listChanged: true`, and streams `notifications/tools/list_changed` on `GET /mcp` / `GET /mcp/<grant_token>` (capped at 2 streams per grant, 16 total).
  - `tools/call` policy denials, `needs-auth`, and upstream execution/transport failures return HTTP `200` with an MCP tool result (`isError: true`).
  - JSON-RPC errors used: `-32001` (unauthorized / missing, invalid, revoked, or expired grant, HTTP `401` with `WWW-Authenticate: Bearer`), `-32005` (upstream transport error envelope), `-32700` (parse error), `-32600` (invalid request), `-32601` (method not found), `-32602` (invalid params / unknown tool), and `-32603` (internal error).
- **Capped on-disk daily-rotating `0600` JSONL audit log:**
  - Default path: `~/.config/databeets/audit/audit-YYYY-MM-DD.jsonl` (honors `XDG_CONFIG_HOME`; override with `--audit-dir` or `[server] audit_dir`).
  - UTC daily rotation, `0600` files in a `0700` dir (`O_NOFOLLOW` + `fstat` ownership/regular-file checks; refuses symlinks and foreign-owned dirs).
  - Caps: **4 KiB** (`4096` bytes) per entry's arguments (truncated with SHA-256 hash), **16 KiB** (`16384` bytes) max entry size, **200 MiB** (`209715200` bytes) max folder size (oldest files deleted first, pruned at startup and rotation), **30-day** default retention (`--audit-retention-days`; `0` disables age pruning), **20 denied entries/grant/sec** rate limit.
  - Non-blocking `fcntl.flock` with `0.25s` timeout so a held lock cannot stall `/health` or MCP calls; tail-only startup reload (up to `4 MiB` / `2,000` in-memory entries).
  - `escape_log_field()` escapes control and BiDi characters before writing to `bouncer.log`.
  - Queryable via `bouncer audit`, `GET /admin/audit` (default `limit=200`, max `2000`), and the Web UI with `grant`, `provider`, `tool` (exact or glob), `decision`, `run_id`, `workflow`, `lane`, and `limit` filters.
- **Built-in zero-cookie Web UI (`bouncer ui`):** Authenticated via `sessionStorage` + `Authorization: Bearer` (12-hour TTL; zero cookies; zero secrets embedded in HTML or accepted from browser forms). Omits full tool lists from overview polls (lazy-loaded via `GET /admin/providers/<provider>/tools`), requires confirmation before switching a grant to Live or replacing a provider, strips/exposes invisible characters, and uses strict non-evicting in-place DOM updates.
- **Optional TLS (`--tls-cert` / `--tls-key`):** Enable native TLS 1.2+ on `bouncer serve` (or via `server.tls_cert` / `server.tls_key` in `bouncer.toml`). TLS handshakes run per worker (`do_handshake_on_connect=False`) under the 5s header deadline so a silent connection cannot block the listener.

## Configuration (`~/.config/databeets/bouncer.toml`)

Override the config path with `--config <path>` or `BOUNCER_CONFIG` (otherwise honors `XDG_CONFIG_HOME`). Before loading (startup, `SIGHUP`, or `bouncer reload`), Bouncer verifies the config file and its parent directory are owned by the effective user and are **not** group- or world-writable, opening with `O_NOFOLLOW` + `fstat` and refusing symlinks or insecure modes.

**Secrets are forbidden anywhere in `bouncer.toml`** — the loader recursively inspects the entire TOML tree (normalizing camelCase, hyphens, spaces, and mixed case) and rejects 15 forbidden secret keys: `token`, `access_token`, `refresh_token`, `client_secret`, `api_key`, `apikey`, `x_api_key`, `secret`, `password`, `pass`, `pat`, `authorization`, `bearer`, `bearer_token`, and `private_key`. Plain `env` entries with secret-like names are also rejected; use `[providers.<name>.secret_env]` to map `*_TOKEN` / `*_KEY` env vars to Keychain/store accounts.

The legacy `[server]` keys `ttl`, `allow`, and `allow_providers` are deprecated and ignored with a warning.

```toml
[server]
host = "127.0.0.1"
port = 8090
owner = "local"
mode = "shadow"                # default mode for `bouncer grant add` (readonly | shadow | live)
allow_dynamic_providers = true # set false or pass --no-dynamic-providers to lock down
# socket_path = "~/.local/state/databeets/bouncer.sock"  # override Unix IPC socket (or BOUNCER_SOCKET)
# audit_dir = "~/.config/databeets/audit"                # override rotating JSONL audit directory
audit_retention_days = 30      # daily JSONL retention (0 disables age pruning; 200 MiB folder cap still applies)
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
command = "/opt/homebrew/bin/npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
# cwd = "/path/to/workdir"     # unset defaults to an empty private temp folder
# env = { NODE_ENV = "production" }        # non-secret env only
auth = "static"

# [providers.local-fs.secret_env]
# GITHUB_TOKEN = "github-stdio"            # maps *_TOKEN / *_KEY env var to Keychain/store account
```

## CLI Reference

Top-level flags: `bouncer [--version] [--config <path>] [--socket-path <path>]`.

When a local `bouncer serve` instance is running, CLI `ui`, `status`, `reload`, `audit`, `grant *`, `provider add/remove`, and `auth login/refresh/set/logout` commands communicate exclusively over the local **Unix domain socket** (`~/.local/state/databeets/bouncer.sock`; override with `--socket-path`, `BOUNCER_SOCKET`, or `[server] socket_path`). Before connecting, the CLI verifies with `lstat` that the socket and its parent directory are owned by the effective user, are not symlinks, and have no group/other permissions (`0700` dir, `0600` socket), and checks peer UID via `getpeereid`. There is **no** TCP admin bearer secret. Offline fallback occurs **only** on `FileNotFoundError` / `ConnectionRefusedError` — never on timeouts or errors — and offline grant mutations refuse to write if `bouncer-grants.owner.lock` is held by a running server.

### Open the Web UI, check status, reload config & query audit (`ui`, `status`, `reload`, `audit`)

```bash
bouncer ui [--no-browser] [--socket-path ...] [--config ...]
bouncer status [--socket-path ...] [--config ...]
bouncer reload [--socket-path ...] [--config ...]

bouncer audit [--grant <name_or_id>] [--provider <name>] [--tool <glob>] \
  [--decision allowed|shadowed|denied|needs_auth|error] [--limit 50] \
  [--audit-dir <path>] [--socket-path ...] [--config ...]
```

### Manage named persistent grants (`grant`)

```bash
bouncer grant add <name> [--mode readonly|shadow|live] [--allow "GLOB,..."] \
  [--allow-provider "p1,p2"] [--policy-rule "GLOB=MODE"] [--ttl <sec> | --no-expiry] \
  [--owner <label>] [--socket-path ...] [--grants-file ...] [--config ...]

bouncer grant list [--socket-path ...] [--grants-file ...] [--config ...]
bouncer grant mode <name_or_id> <readonly|shadow|live> [--socket-path ...] [--grants-file ...] [--config ...]
bouncer grant allow <name_or_id> [--allow "GLOB,..."] [--allow-provider "p1,p2"] [...]
bouncer grant update <name_or_id> [--mode ...] [--allow ...] [--allow-provider ...] [--policy-rule "GLOB=MODE"] [...]
bouncer grant rotate <name_or_id> [--socket-path ...] [--grants-file ...] [--config ...]
bouncer grant revoke <name_or_id> [--socket-path ...] [--grants-file ...] [--config ...]
```

### Manage providers (`provider`)

Secrets never go in CLI `argv` or the browser. Use macOS clipboard ingestion (`--token-clipboard`, `--client-secret-clipboard`, optionally with `--clear-clipboard` to wipe the clipboard immediately via `pbcopy`) or stdin (`--token-stdin`, `--client-secret-stdin`).

```bash
# OAuth 2.1 with RFC 7591 Dynamic Client Registration + immediate login
bouncer provider add linear --url https://mcp.linear.app/mcp --login

# OAuth 2.1 with pre-registered app credentials (clipboard or stdin)
bouncer provider add slack --url https://mcp.slack.example/mcp \
  --client-id "$CLIENT_ID" --client-secret-clipboard --clear-clipboard --login
# or: printf '%s' "$CLIENT_SECRET" | bouncer provider add slack \
#   --url https://mcp.slack.example/mcp --client-id "$CLIENT_ID" --client-secret-stdin --login

# Static bearer token or raw API key (clipboard or stdin)
bouncer provider add github --url https://api.githubcopilot.com/mcp \
  --auth static --token-clipboard --clear-clipboard
# or: printf '%s' "$API_KEY" | bouncer provider add github \
#   --url https://api.githubcopilot.com/mcp --auth static --token-stdin

bouncer provider add custom --url https://mcp.example.com/mcp \
  --auth static --auth-header X-API-Key --auth-scheme "" --token-stdin

# Supervised local stdio upstream MCP server (bouncer.toml or Unix-socket CLI only)
bouncer provider add local-fs --transport stdio --command npx \
  --arg -y --arg @modelcontextprotocol/server-filesystem --arg /tmp \
  --env NODE_ENV=production --secret-env GITHUB_TOKEN=github-stdio

# Inspect and remove providers (removal ALWAYS deletes stored credentials so re-adds cannot inherit them)
bouncer provider list [--config ...] [--token-store auto] [--keychain-service ...] [--token-file ...]
bouncer provider remove linear [--socket-path ...] [--config ...] [--token-store auto] [--keychain-service ...] [--token-file ...]
```

Additional `provider add` flags: `--scope`, `--resource`, `--cwd`, `--read-tools`, `--write-tools`, `--no-trust-annotations`, `--name-heuristic`, `--allow-unverified-pkce`, `--allow-missing-iss`, `--no-browser`, `--callback-port 0`, `--http-timeout 15.0`, `--login-timeout 180.0`, `--socket-path`, `--config`, `--token-store auto`, `--keychain-service databeets.bouncer`, `--token-file`.

### Manage credentials (`auth`)

```bash
bouncer auth login <provider> [--url ...] [--scope ...] [--client-id ...] \
  [--client-secret-stdin | --client-secret-clipboard] [--clear-clipboard] \
  [--resource ...] [--allow-missing-iss] [--callback-port 0] [--no-browser] \
  [--http-timeout 15.0] [--login-timeout 180.0] [...]

bouncer auth set <provider> (--from-clipboard | --token-stdin | --stdin) \
  [--clear-clipboard] [--url ...] [--auth-header ...] [--auth-scheme ...] [...]

bouncer auth refresh <provider> [--http-timeout 15.0] [...]
bouncer auth status <provider> [--config ...] [--token-store auto] [--keychain-service ...] [--token-file ...]
bouncer auth logout <provider> [...]
```

### Manage the macOS LaunchAgent (`service`)

```bash
# Install ~/Library/LaunchAgents/xyz.databeets.bouncer.plist (0600) with Umask 077, explicit PATH,
# and 0600 log at ~/.local/state/databeets/bouncer.log inside a 0700 dir.
# Refuses editable installs by default (use `uv tool install .` or `brew install databeets/tap/bouncer`).
bouncer service install [--plist-path ...] [--log-path ...] [--host ...] [--port ...] \
  [--load] [--allow-editable] [--socket-path ...] [--config ...]

bouncer service status [--plist-path ...] [--socket-path ...] [--config ...]
bouncer service uninstall [--plist-path ...] [--unload]
```

### Run the gateway (`serve`)

```bash
bouncer serve [--provider name=url] [--host ...] [--port ...] \
  [--tls-cert <cert.pem> --tls-key <key.pem>] \
  [--audit-dir <path>] [--audit-retention-days 30] \
  [--owner <label>] [--upstream-timeout 30.0] [--quiet] \
  [--no-config] [--no-dynamic-providers] [--allow-remote-bind] \
  [--socket-path ...] [--grants-file ...] [--config ...] \
  [--token-store auto] [--keychain-service databeets.bouncer] [--token-file ...]
```

Send `SIGHUP` to `bouncer serve` (or run `bouncer reload`) to re-read `bouncer.toml` live without dropping active credentials or restarting harnesses. `--no-config` uses an in-memory credential store unless `--token-file` is set and disables default config/socket/grants/audit paths unless explicitly passed.

## HTTP & Unix Socket Endpoints

- **Agent data plane (`/mcp`, `/mcp/<grant_token>`):**
  - `POST /mcp` (`Authorization: Bearer <cap_token>`) or `POST /mcp/<grant_token>` — Streamable HTTP JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`, plus `notifications/cancelled` forwarded with per-`(grant_id, request_id)` mapping). Validates optional `MCP-Protocol-Version` header and rejects non-loopback `Origin` headers.
  - `GET /mcp` / `GET /mcp/<grant_token>` — authenticated SSE stream delivering `notifications/tools/list_changed` (capped at 2 per grant, 16 total; closes on rotate; 15s keepalive).
  - `DELETE /mcp` / `DELETE /mcp/<grant_token>` — `204 No Content`.
- **Public readiness (`GET /health`):**
  - Loopback `Host` required. Returns minimal readiness JSON (`ok`, `version`, `providers` count, `audit_ok`) with **no** provider names, filesystem paths, or raw error strings.
- **Admin & Web UI (Unix socket `~/.local/state/databeets/bouncer.sock`, OR loopback-only with 12h Bearer UI session token; zero cookies; no TCP admin bearer secret):**
  - `GET /` — SPA dashboard shell with zero embedded secrets.
  - `GET /login?code=...` — `302` redirect to `/#code=...`.
  - `POST /admin/ui/login-code` *(Unix socket only; rejects UI sessions with `403`)* — mints a 60s single-use UI login link.
  - `POST /admin/session/exchange` *(strict same-origin loopback)* — atomically consumes the 60s code and returns a 12-hour Bearer UI session token (`session_token`) held in `sessionStorage`.
  - `POST /admin/logout` — revokes the current UI session token.
  - `POST /admin/reload` — live-reloads `bouncer.toml` (enforcing `O_NOFOLLOW` + ownership/mode checks).
  - `GET /admin/overview` *(optional `?include_tools=1`)*, `GET /admin/providers/<provider>/tools`, `GET /admin/health`.
  - `GET /admin/grants`, `POST /admin/grants`, `PATCH /admin/grants/<name_or_id>`, `POST /admin/grants/<name_or_id>/rotate`, `DELETE /admin/grants/<name_or_id>`.
  - `POST /admin/providers` *(rejects duplicates with `409`; over TCP/session, rejects `stdio`, `command`/`args`/`env`/`cwd`/`secret_env`, `token`, `client_secret`, and `auth` other than `oauth`/`none` with `403`)*, `DELETE /admin/providers/<provider>` *(always deletes stored credentials)*.
  - `POST /admin/providers/<provider>/oauth/start`, `POST /admin/providers/<provider>/refresh`, `POST /admin/providers/<provider>/reload` *(`409` while `save_pending`)*, `POST /admin/providers/<provider>/credentials` *(Unix socket only; rejects UI sessions with `403`)*.
  - `GET /admin/audit` — filters: `grant`, `provider`, `tool`, `decision`, `run_id`, `workflow`, `lane`, `limit` (default `200`, max `2000`).
  - `GET /oauth/callback` — loopback OAuth 2.1 callback (`state` + RFC 9207 `iss` verified; single-use flash via `GET /admin/oauth-flash/<flash_id>`).

## Security Model

- **Unix socket boundary & sandbox deny list:** Local CLI tools and `Bouncer.app` authenticate exclusively over `0600` `~/.local/state/databeets/bouncer.sock` inside a `0700` state directory. Bouncer `chmod 0700`s a user-owned pre-existing state directory (refusing foreign-owned, symlinked, or untightenable dirs), binds the socket under umask `077`, records `(st_dev, st_ino)` so shutdown unlinks only its own socket, and verifies `lstat` + `getpeereid` peer UID on every CLI/`Bouncer.app` connect. Because `0600` does **not** isolate same-user processes, **any sandboxed agent MUST be denied access to**:
  - `~/.local/state/databeets/bouncer.sock` (no connect)
  - `~/.local/state/databeets/` (no write/rename/unlink)
  - `~/.config/databeets/` (no read/write)
  - `~/.config/databeets/bouncer.toml`
  - `~/.config/databeets/bouncer-grants.json`
  - `~/.config/databeets/bouncer-grants.owner.lock`
  - `~/.local/state/databeets/bouncer-refresh.lock` (and any custom `--token-file` / `--config` sibling lock)
  - macOS Keychain (e.g. `/usr/bin/security` and login keychain)
- **No TCP admin secret & zero secrets in browser:** There is no TCP admin bearer secret. Browser UI sessions hold a 12-hour Bearer token in `sessionStorage` (zero cookies, strict same-origin `Origin` for mutations), cannot mint login codes, cannot configure `stdio` providers or `command`/`args`/`env`/`cwd`/`secret_env`, and cannot submit `token`, `client_secret`, or static auth credentials. `stdio` providers and secrets are accepted only via `bouncer.toml` or CLI over `bouncer.sock`.
- **Write-only secrets & multi-form scrubbing:** Credentials enter only via clipboard (`--token-clipboard`, `--client-secret-clipboard`, `auth set --from-clipboard`), stdin, or OAuth callback — never via `argv` or `bouncer.toml`. A single-pass Wu-Manber multi-pattern redactor scrubs literal (≥8 chars), JSON-escaped, URL-encoded (including lowercase and double-encoded), base64 (all alignments), and hex forms plus `stdio` `env` values and grant-token shapes across values and object keys.
- **Connect-time DNS/IP pinning & redirect protection:** Upstream hosts are resolved at connect time, validated against link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `instance-data`, etc.), unspecified, multicast, and reserved ranges, and pinned directly while preserving `Host` and TLS SNI. Admin-entered provider URLs allow `https://` to public or private RFC1918/ULA hosts (`http://` is loopback-only). Upstream-discovered OAuth endpoints block private RFC1918/ULA and CGNAT IPs and require `https://` outside loopback. HTTP 3xx redirects and system proxies (`ProxyHandler({})`) are disabled.
- **HTTP, TLS & starvation hardening:** Loopback bind enforced by default (`--allow-remote-bind` required otherwise); strict loopback `Host` check (including `/health`); `Origin` checks on `/mcp` and `/admin/*`; `Transfer-Encoding` and invalid/duplicate `Content-Length` rejected; unread bytes force `Connection: close`; per-connection TLS handshake (`do_handshake_on_connect=False`), 5s wall-clock header deadline, wall-clock body deadline, JSON nesting depth cap (`64`), dedicated 16-worker Unix admin pool, SSE stream caps (`2`/grant, `16` total), and 4 MiB upstream response cap; per-request nonce CSP, `X-Frame-Options: DENY`, and zero `innerHTML`.
- **Locked-down provider registry:** Pass `--no-dynamic-providers` (or `allow_dynamic_providers = false`) to disable runtime `POST/DELETE /admin/providers`.
- **Same-user threat boundary (honest limit):** Unsandboxed processes running as your OS user can still access the Unix socket, config/state files, and Keychain items created via `/usr/bin/security`. Bouncer is a **hard security boundary** for **sandboxed agents** (with the deny list above enforced) and a **guardrail against accidental writes and mistakes** for unsandboxed local agents.

## Credential Storage & Companion Apps

- **macOS Keychain:** Credentials and the `_admin` internal key are stored in macOS Keychain (`databeets.bouncer`, override via `--keychain-service`) via stdin-only `/usr/bin/security -i` with atomic versioned chunking (`chunked:v2:<ver>:<N>:<sha256>` across `<account>#v<ver>#c0..N-1`, each prefixed `b64:`). Manual self-test script: `uv run python scripts/keychain_selftest.py` (uses a temporary throwaway keychain and service `databeets.bouncer.selftest`; never touches `login.keychain-db` or `databeets.bouncer`; not run automatically by agents or the test suite).
- **Linux / fallback:** `--token-store auto` falls back to `0600` `~/.config/databeets/bouncer-tokens.json` (`--token-file <path>`, `fcntl.flock`, atomic writes). Suitable for a single-user laptop or encrypted dev VM, not a production cloud secret store.
- **Persistent named grants:** `~/.config/databeets/bouncer-grants.json` (`--grants-file <path>`, `0600`, `fcntl.flock`, server-lifetime `bouncer-grants.owner.lock`, SHA-256 token hashes only).
- **Companion macOS menubar app (`bouncer-mac` / `Bouncer.app`):** Published at [`github.com/databeets/bouncer-mac`](https://github.com/databeets/bouncer-mac) and in `databeets/tap` (`Casks/bouncer-mac.rb` `0.1.0`). Zero third-party dependencies, `LSUIElement`, talks exclusively over `bouncer.sock` with `lstat`/`getpeereid` checks, hardened runtime ad-hoc signing (`--options runtime`), strict loopback login URL validation, Homebrew vs custom launchd detection, and Live/Restart confirmations. Developer ID code signing (for tighter Keychain ACL isolation) is planned.

## Development & Tests

```bash
# Run without installing
uv run bouncer --help

# Run the self-contained end-to-end demo & benchmark
uv run python -m bouncer.demo

# Run the full unit test suite (always isolate HOME/XDG/BOUNCER_* in automated scripts)
uv run python -m unittest discover -s tests -t . -v

# Manual macOS Keychain self-test (owner-run only; uses throwaway keychain)
uv run python scripts/keychain_selftest.py
```

## License

[MIT](LICENSE) — Copyright (c) 2026 Dmitry Kachaev.
