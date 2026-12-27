# bouncer

Local capability-enforcing MCP gateway for AI coding agents (`v0.1.3`).

`bouncer` runs on `127.0.0.1` between your AI coding harnesses (OpenCode, Claude Code, Codex, Cursor, or local scripts) and upstream MCP servers (Streamable HTTP and supervised local `stdio` subprocesses) as a single credential chokepoint — enforcing per-grant provider and tool allowlists, `readonly` / `shadow` / `live` write controls with ordered policy rules, OAuth 2.1 + PKCE + DCR with single-flight token refresh, capped daily-rotating JSONL audit logs, and OS-backed secret storage.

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

- **Always-namespaced tool names (`<provider>__<tool>`):** Every upstream tool is always exposed as `<provider>__<tool>` (e.g. `linear__list_issues`, `github__get_issue`). Adding or removing a provider never renames another provider's tools and prevents cross-provider tool shadowing. Provider names must match `^[a-z0-9]+(-[a-z0-9]+)*$` (1–64 chars: lowercase letters, digits, single hyphens; no underscores, no `_admin`, and no reserved secret keywords). Upstream tool names must be 1–128 characters of `[A-Za-z0-9_.-]`, and the exposed `<provider>__<tool>` name may not exceed 128 characters; other tools are dropped with a discovery warning.
- **Per-grant provider scoping, tool allowlists & policy rules:**
  - Restrict any grant to specific upstream providers (`--allow-provider linear,github`; defaults to `*`) and `<provider>__<tool>` glob patterns (`--allow "linear__list_*,*__get_*"`; defaults to `*`). Scoped grants only discover allowed upstreams (`(owner, provider)`-scoped caches with single-flight discovery, 60s TTL, stale-while-revalidate refresh, `5s → 15s → 60s` failure backoff, and a 15s per-grant negative cache for unknown tool names). Tool discovery drops schemas nested deeper than 64 levels rather than failing healthy providers. A cached tool definition older than the cache TTL (60s) is refreshed before a `tools/call` is classified, so a tool the upstream has re-labelled as destructive is not called under its old class; if that refresh fails, times out or is in back-off, the tool is treated as a write (refused in `readonly`, shadowed in `shadow`; `live` is unaffected) and the reply and the audit entry say that its classification could not be refreshed.
  - Layer ordered **per-provider / per-tool policy rules** (`--policy-rule "GLOB=MODE"` / `policy_rules` in API & Web UI, evaluated first-match-wins over `<provider>__<tool>` names with modes `readonly | shadow | live | deny`, falling back to the grant's default `mode`). Policy linting warns on unreachable rules and unprefixed globs.
  - Case: `allowed_tools` patterns and `live` rules match **case-sensitively**, because they grant (so `b__delete_issue` does not also permit `b__Delete_Issue`); `deny`, `readonly` and `shadow` rules **ignore case**, because they restrict (so `b__Delete_Issue` cannot slip past `*__delete_*=deny` or `*__delete_*=shadow`).
  - Grant names, provider names, `allowed_providers` entries and patterns may not contain invisible or direction-changing characters (Unicode categories Cc, Cf, Cs, Co, Zl, Zp, spaces other than U+0020, the Hangul and Braille blanks, and the Unicode default-ignorable code points such as U+034F and the variation selectors); they are refused with an error naming the code point. Patterns matched against tool names (`allowed_tools`, policy rules, provider `read_tools`/`write_tools`) may contain only `A-Z a-z 0-9 _ . -` and the glob syntax `* ? [...] [!...]`; any other character (an invisible one, a look-alike letter from another alphabet, a space) is refused with its code point, because no tool name can contain it and the pattern could never match. Grants or providers saved earlier with such a pattern still load, with a warning at start-up and on reload. The server and the offline CLI share one validation.
- **Named persistent grants + ephemeral API grants (single-owner grants file, no fallback grant):**
  - Persistent named grants live in `0600` `~/.config/databeets/bouncer-grants.json` (SHA-256 token hashes only, no expiry by default via `--no-expiry`, shared `grants_store.py` logic used by both server and CLI).
  - While running, `bouncer serve` holds a server-lifetime owner lock (`bouncer-grants.owner.lock`). Offline CLI commands refuse to mutate the grants file while that lock is held and report which server holds it. An owner lock file with more than one hard link is refused.
  - Grant writes wait at most 2 seconds for the grants file lock, then fail with an error (HTTP `500`, `grant store error: …`); no grants-file I/O happens while the server's state lock is held. A revoke whose file write fails still refuses the token at once in the running server (the reply says `revoked_in_memory: true`). The server writes it again at the next revoke and at shutdown (waiting at most about 2 seconds); if it still cannot be written, the log says `REVOKE NOT SAVED` and that the grant will be valid again after a restart. The server notices a revoke written to the file by someone else (for example the offline CLI) within about a second.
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
  - A bare `command` is pinned to an absolute path (found on `PATH`, not resolved through symlinks, so a Homebrew tool keeps its stable `bin` path) when the provider is added, by the CLI and again by the server. Unset `cwd` defaults to an empty private temp folder; leftover private folders from a crash are removed at the next start. Children start in their own session (`start_new_session=True`) and are torn down with `killpg` (TERM then KILL) so grandchildren cannot linger or hold pipes open. Before signalling, Bouncer also lists the child's descendants (one bounded `/bin/ps` call) and afterwards kills any that left the group with `setsid` and are still alive with the same start time. Limit: a descendant that had already detached to PID 1 before that snapshot (its parent exited) cannot be found. Pipes use `os.read` on raw descriptors.
  - A stdio child must answer `initialize` with a supported protocol version (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`); otherwise the call fails. Writes to the child's input are bounded by the call deadline: if the child does not read its input in time, the call fails at its deadline, and if part of a message was already written the child is restarted.
  - Minimal allowlisted base environment plus Keychain/store secret injection via `secret_env` / `--secret-env VAR=ACCOUNT` (variable name must match `^[A-Z][A-Z0-9_]*_(TOKEN|KEY)$`). The variable gets the access token of the account's stored record (`bouncer auth set <account>`, or an OAuth login), or the account's text as it is when it is a plain secret and not a record.
  - Plain `env` names must match `^[A-Za-z_][A-Za-z0-9_]*$`. Values in plain `env` are stored in `bouncer.toml` **in clear text**, so names that look like secrets are refused (names containing `token`, `secret`, `password`, `passwd`, `apikey`, `privatekey` or `credential`; ending in `auth`, `session`, `cookie`, `credentials` or `creds`; or with a word `pat`, `pass`, `pwd`, `bearer`, `authorization` or `key`): use `secret_env` for those. Setting `PATH`, `DYLD_*`, `LD_*`, `NODE_OPTIONS`, `PYTHON*` or `BASH_ENV` is allowed (only the owner can write `bouncer.toml` or use the socket) but prints a warning when the provider is added and each time the child starts.
  - Cancellation (`notifications/cancelled`) maps `(grant_id, request_id)` to the child's request id so one grant cannot cancel another grant's call, and Bouncer cancels automatically when its own call deadline passes.
- **Full OAuth 2.1 + PKCE + DCR lifecycle:** Automatic RFC 9728 Protected Resource Metadata (per RFC 9728 §3.3 the PRM `resource` must be the MCP URL, and only the root document may name the origin; a configured `resource` must be the URL or a parent path on the same origin; RFC 8707 `resource` is always sent), RFC 8414 / OIDC Authorization Server Metadata (exact issuer check, no multi-tenant root fallback, RFC 9207 `iss` callback check with opt-in `allow_missing_iss = true`), required PKCE `S256` verification (overrideable per provider via `allow_unverified_pkce = true`), RFC 7591 Dynamic Client Registration (`application_type: "native"`), single-flight token refresh synchronized under a per-provider lock and a cross-process lock (one `bouncer-refresh.<provider>.lock` per account next to the token store, so a slow provider never blocks another; a waiter gives up after 60 s, or the upstream timeout + 30 s if that is longer, which is more than one token-endpoint deadline plus a save), memory-first persistence with background retry when a save fails, a `0600` recovery file (in a `0700` `recovery/` folder beside the lock) written when a save cannot be completed (by the CLI at once, by the server at shutdown; under a temporary name and renamed into place, so a half-written file is never read) and imported into the store at the next start-up or refresh and then deleted, only from a real `recovery/` folder of this user (set to `0700` if needed) and only files that are `0600`, regular, single-linked and bound to the provider's address; a file that is not a valid record is renamed `.bad`; logout and removal delete every recovery file of the account, including refused and `.bad` ones; a new login or token always outranks and deletes older recovery files (a refresh is refused while a recovery file exists that cannot be imported, so a stale refresh token is never spent), logout/removal serialized under the account's refresh lock and cross-process lock (a logout that times out changes nothing) with best-effort RFC 7009 revocation (same-origin endpoint check, `5s` deadline; logout, removal, reload and setting a token answer `503` "provider is busy, try again" with nothing changed if a refresh holds the lock for more than twice its own wait), step-up on an upstream `403` with `WWW-Authenticate: Bearer error="insufficient_scope"` (see Credentials below), and atomic versioned Keychain chunking (`chunked:v2:<ver>:<N>:<sha256>`).
- **MCP protocol & JSON-RPC error codes:**
  - Streamable HTTP JSON-RPC 2.0 (`POST /mcp` with Bearer token or `POST /mcp/<grant_token>`, supporting JSON and `text/event-stream` SSE-framed upstream replies; deprecated HTTP+SSE transport is not supported).
  - Negotiates MCP protocol versions `2025-11-25` *(default)*, `2025-06-18`, `2025-03-26`, and `2024-11-05`, validates optional `MCP-Protocol-Version` headers (`400` if unsupported), returns an `Mcp-Session-Id` (`sess_...`), advertises `capabilities.tools.listChanged: true`, and streams `notifications/tools/list_changed` on `GET /mcp` / `GET /mcp/<grant_token>` (capped at 2 streams per grant, 16 total).
  - An HTTP upstream may answer `initialize` with `2025-11-25`, `2025-06-18`, `2025-03-26` or `2024-11-05` (the same list as for stdio children).
  - Bouncer answers `404` to an `Mcp-Session-Id` it did not issue for that grant, or one ended with `DELETE /mcp`; the client then starts a new session with `initialize`. Session ids stay valid across a Bouncer restart but stop working when the grant's token is rotated.
  - Each grant may have at most 8 `POST /mcp` calls in flight (`bouncer serve --max-inflight-per-grant N`); more get HTTP `429` with `Retry-After: 1` (JSON-RPC `-32000`), before the request body is parsed. Each refusal is audited after the reply (`decision: "denied"`, method `mcp (refused before the body was read)`).
  - `tools/list` returns every provider's tools in one reply and never sends `nextCursor`, so a `cursor` other than absent, `null` or `""` gets JSON-RPC `-32602` (invalid params).
  - `tools/call` policy denials, `needs-auth`, and upstream execution/transport failures return HTTP `200` with an MCP tool result (`isError: true`).
  - JSON-RPC errors used: `-32001` (unauthorized / missing, invalid, revoked, or expired grant, HTTP `401` with `WWW-Authenticate: Bearer`), `-32005` (upstream transport error envelope), `-32700` (parse error), `-32600` (invalid request), `-32601` (method not found), `-32602` (invalid params / unknown tool / a `tools/list` cursor), `-32603` (internal error), and `-32000` (too many calls in flight for the grant, HTTP `429`).
- **Capped on-disk daily-rotating `0600` JSONL audit log:**
  - Default path: `~/.config/databeets/audit/audit-YYYY-MM-DD.jsonl` (honors `XDG_CONFIG_HOME`; override with `--audit-dir` or `[server] audit_dir`).
  - UTC daily rotation, `0600` files in a `0700` dir (`O_NOFOLLOW` + `fstat` ownership/regular-file checks; refuses symlinks and foreign-owned dirs). While today's file is unsound (a symlink, more than one hard link, another owner) the audit is reported as unhealthy, until a write to a sound file has succeeded.
  - Caps: **4 KiB** (`4096` bytes) per entry's arguments (truncated with SHA-256 hash), **16 KiB** (`16384` bytes) max entry size, **200 MiB** (`209715200` bytes) max folder size (oldest files deleted first, pruned at startup and rotation), **30-day** default retention (`--audit-retention-days`; `0` disables age pruning).
  - Flood limits: decisions other than `allowed` are limited to **20 entries per grant per second**, and once today's file reaches **one eighth of the folder cap** (25 MiB by default) further entries are not written one by one. Both are counted instead and written as `summary` lines (at most every 60s, at a day change, and at shutdown) with the fields `ts`, `decision: "summary"`, `summary_of` (the original decision), `reason` (`rate_limited` or `day_share_exceeded`), `grant_id`, `grant_name`, `count`, `first_ts`, `last_ts`, and `tools` (up to 5 tool names). Beyond 32 distinct groups the rest are merged into one line with `summary_of: "*"`, `reason: "merged"`, `grant_id: null`, `count`, `grants` (number of grants), `first_ts`, and `last_ts`. Summary lines appear in the running server's audit view (`GET /admin/audit`, the Web UI) when they are written, not only after a restart. Calls refused by the per-grant in-flight limit (`429`) are audited as `denied` and fall under the same per-grant limit, so a flood shows up as counted summaries. An entry that is only counted is not also shown as a full entry, so the running server's view and the file give the same totals. Nothing is removed from memory before it is on disk: after any failed write Bouncer backs off for 2 s and retries in the background (and at the next decision), without duplicates; `audit_ok` stays false until what is pending has been written; and when the pending buffer is full (512 entries or 1 MiB, with a disk that stays full or locked) further entries are counted in one line with `reason: "pending_overflow"`.
  - Non-blocking `fcntl.flock` with `0.25s` timeout so a held lock cannot stall `/health` or MCP calls (entries are buffered and retried after a 2s back-off); tail-only startup reload (up to `4 MiB` / `2,000` in-memory entries).
  - `escape_log_field()` escapes control and BiDi characters before writing to `bouncer.log`.
  - Queryable via `bouncer audit`, `GET /admin/audit` (default `limit=200`, max `2000`), and the Web UI with `grant`, `provider`, `tool` (exact or glob), `decision`, `run_id`, `workflow`, `lane`, and `limit` filters.
- **Built-in zero-cookie Web UI (`bouncer ui`):** Authenticated via `sessionStorage` + `Authorization: Bearer` (12-hour TTL; zero cookies; zero secrets embedded in HTML or accepted from browser forms). Omits full tool lists from overview polls (lazy-loaded via `GET /admin/providers/<provider>/tools`), requires confirmation before switching a grant to Live or replacing a provider, and uses strict non-evicting in-place DOM updates.
  - Invisible or look-alike characters in names, rules and tool names are shown as `‹U+200B›`, never hidden, and the editors refuse to save them. This includes every Unicode default-ignorable code point (for example U+2065, U+FFF0–U+FFF8, U+E0000–U+E0FFF).
  - Revoke, Rotate, Remove provider and creating a Live grant need a second click. So does any change to the mode, allowed tools, allowed providers or policy rules (including their order) of a grant that can run Live afterwards (mode Live, or any rule `live`, even one an earlier rule shadows). An edit after the first click cancels it; a click within 0.4 s of the first is ignored. This check is made in the page, not by the server.
  - A section that is being edited is not refreshed; a "Paused" strip shows how many changes are waiting, with an **Apply now** button.
  - When more than 32 browser sessions are open the oldest is signed out, an audit line is written and that tab says why. **Sign out everywhere** also cancels pending login codes.
  - The tool drawer shows 100 tools at a time.
- **Optional TLS (`--tls-cert` / `--tls-key`):** Enable native TLS 1.2+ on `bouncer serve` (or via `server.tls_cert` / `server.tls_key` in `bouncer.toml`). TLS handshakes run per worker (`do_handshake_on_connect=False`) under the 5s header deadline so a silent connection cannot block the listener.

## Configuration (`~/.config/databeets/bouncer.toml`)

Override the config path with `--config <path>` or `BOUNCER_CONFIG` (otherwise honors `XDG_CONFIG_HOME`). Before loading (startup, `SIGHUP`, or `bouncer reload`), Bouncer verifies the config file and its parent directory are owned by the effective user and are **not** group- or world-writable, opening with `O_NOFOLLOW` + `fstat` and refusing symlinks or insecure modes.

**Secrets are forbidden anywhere in `bouncer.toml`** — the loader recursively inspects the entire TOML tree (normalizing camelCase, hyphens, spaces, and mixed case) and rejects 15 forbidden secret keys: `token`, `access_token`, `refresh_token`, `client_secret`, `api_key`, `apikey`, `x_api_key`, `secret`, `password`, `pass`, `pat`, `authorization`, `bearer`, `bearer_token`, and `private_key`. Plain `env` values are stored here in clear text, so plain `env` entries with secret-like names are also rejected; use `[providers.<name>.secret_env]` to map `*_TOKEN` / `*_KEY` env vars to Keychain/store accounts.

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
# env = { NODE_ENV = "production" }        # non-secret env only (stored in clear text)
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
  [--decision allowed|shadowed|denied|needs_auth|error|summary] [--limit 50] \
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

Leaving `--allow` out of `grant add` allows every tool (`*`); an `--allow` that is given but holds no pattern (`--allow ""`, `" "`, `","`) is refused in `grant add`, `grant allow` and `grant update`, as are an empty `--allow-provider`, `--read-tools` or `--write-tools`. `grant update` and `grant allow` validate the same way with and without a running server (invisible characters, unknown providers).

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
  [--load] [--force] [--allow-editable] [--socket-path ...] [--config ...]

bouncer service status [--plist-path ...] [--socket-path ...] [--config ...]
bouncer service uninstall [--plist-path ...] [--unload]
```

`service install` checks that the `bouncer` executable it writes into the plist runs this build. It refuses, unless you pass `--force`, when a plist already exists with different contents or when a Homebrew job (`homebrew.mxcl.bouncer` / `sh.brew.bouncer`) exists. `service uninstall` removes only a plist whose label is Bouncer's own (`xyz.databeets.bouncer`). At start-up `bouncer serve` rotates `bouncer.log` when it is over 5 MiB (`bouncer.log.1` to `.3` are kept).

### Run the gateway (`serve`)

```bash
bouncer serve [--provider name=url] [--host ...] [--port ...] \
  [--tls-cert <cert.pem> --tls-key <key.pem>] \
  [--audit-dir <path>] [--audit-retention-days 30] \
  [--owner <label>] [--upstream-timeout 30.0] [--max-inflight-per-grant 8] [--quiet] \
  [--no-config] [--no-dynamic-providers] [--allow-remote-bind] \
  [--socket-path ...] [--grants-file ...] [--config ...] \
  [--token-store auto] [--keychain-service databeets.bouncer] [--token-file ...]
```

Send `SIGHUP` to `bouncer serve` (or run `bouncer reload`) to re-read `bouncer.toml` live without dropping active credentials or restarting harnesses. `--no-config` uses an in-memory credential store unless `--token-file` is set and disables default config/socket/grants/audit paths unless explicitly passed.

## HTTP & Unix Socket Endpoints

- **Agent data plane (`/mcp`, `/mcp/<grant_token>`):**
  - `POST /mcp` (`Authorization: Bearer <cap_token>`) or `POST /mcp/<grant_token>` — Streamable HTTP JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`, plus `notifications/cancelled` forwarded with per-`(grant_id, request_id)` mapping). Checks the grant token and, when the request carries one, the `Origin` header (non-loopback origins get `403`); it does **not** check the `Host` header or the caller's address, because containers reach Bouncer through a non-loopback name such as `host.container.internal`. The grant token is the access control for `/mcp`. Validates the optional `MCP-Protocol-Version` header. More than 8 calls in flight for one grant get `429` with `Retry-After: 1`.
  - `GET /mcp` / `GET /mcp/<grant_token>` — authenticated SSE stream delivering `notifications/tools/list_changed` (capped at 2 per grant, 16 total; closes on rotate; 15s keepalive).
  - `DELETE /mcp` / `DELETE /mcp/<grant_token>` — needs a grant token (`401` without one); ends the session named by `Mcp-Session-Id` and answers `204 No Content` (`404` for an id Bouncer did not issue for that grant).
- **Public readiness (`GET /health`):**
  - Loopback `Host` required. Returns minimal readiness JSON (`ok`, `version`, `providers` count, `audit_ok`) with **no** provider names, filesystem paths, or raw error strings.
- **Admin & Web UI (Unix socket `~/.local/state/databeets/bouncer.sock`, OR loopback-only with 12h Bearer UI session token; zero cookies; no TCP admin bearer secret):**
  - `GET /` — SPA dashboard shell with zero embedded secrets.
  - `GET /login?code=...` — `302` redirect to `/#code=...`.
  - `POST /admin/ui/login-code` *(Unix socket only; rejects UI sessions with `403`)* — mints a 60s single-use UI login link.
  - `POST /admin/session/exchange` *(strict same-origin loopback)* — atomically consumes the 60s code and returns a 12-hour Bearer UI session token (`session_token`) held in `sessionStorage`. The request body may be at most 4 KiB and must arrive within 2 s.
  - `POST /admin/logout` — revokes the current UI session token.
  - `POST /admin/reload` — live-reloads `bouncer.toml` (enforcing `O_NOFOLLOW` + ownership/mode checks).
  - `GET /admin/overview` *(optional `?include_tools=1`)*, `GET /admin/providers/<provider>/tools`, `GET /admin/health`.
  - `GET /admin/grants`, `POST /admin/grants`, `PATCH /admin/grants/<name_or_id>`, `POST /admin/grants/<name_or_id>/rotate`, `DELETE /admin/grants/<name_or_id>`.
  - `POST /admin/providers` *(rejects duplicates with `409`; over TCP/session, rejects `stdio`, `command`/`args`/`env`/`cwd`/`secret_env`, `token`, `client_secret`, and `auth` other than `oauth`/`none` with `403`)*, `DELETE /admin/providers/<provider>` *(always deletes stored credentials)*.
  - `POST /admin/providers/<provider>/oauth/start`, `POST /admin/providers/<provider>/refresh`, `POST /admin/providers/<provider>/reload` *(`409` while `save_pending`)*, `POST /admin/providers/<provider>/credentials` *(Unix socket only; rejects UI sessions with `403`)*.
  - `GET /admin/audit` — filters: `grant`, `provider`, `tool`, `decision`, `run_id`, `workflow`, `lane`, `limit` (default `200`, max `2000`).
  - `GET /oauth/callback` — loopback OAuth 2.1 callback (`state` + RFC 9207 `iss` verified; single-use flash via `GET /admin/oauth-flash/<flash_id>`).

## Security Model

- **Unix socket boundary & sandbox deny list:** Local CLI tools and `Bouncer.app` authenticate exclusively over `0600` `~/.local/state/databeets/bouncer.sock` inside a `0700` state directory. Bouncer `chmod 0700`s a user-owned pre-existing state directory (refusing foreign-owned, symlinked, or untightenable dirs), binds the socket under umask `077`, records `(st_dev, st_ino)` so shutdown unlinks only its own socket, and verifies `lstat` + `getpeereid` peer UID on every CLI/`Bouncer.app` connect. The socket is owned through an `flock` on `<socket>.lock` beside it, so a second `bouncer serve` refuses to start while the first is alive (and never takes over a live socket). The socket path must not contain `..` components, and every folder from the socket's folder up to the home folder must belong to you (or root), not be a symlink, and not be group- or world-writable; the server and the CLI both check this. Because `0600` does **not** isolate same-user processes, **any sandboxed agent MUST be denied access to**:
  - `~/.local/state/databeets/bouncer.sock` (no connect)
  - `~/.local/state/databeets/` (no write/rename/unlink)
  - `~/.config/databeets/` (no read/write)
  - `~/.config/databeets/bouncer.toml`
  - `~/.config/databeets/bouncer-grants.json`
  - `~/.config/databeets/bouncer-grants.owner.lock` and `~/.config/databeets/bouncer-grants.json.lock`
  - Keychain store (the default on macOS), all in `~/.config/databeets/`: `bouncer-refresh.<provider>.lock` (one per account), `bouncer-keychain.<hash>.lock` and `bouncer-keychain.<hash>.inflight` (one each per account), and the `recovery/` folder
  - File store (`--token-file <path>`, default `~/.config/databeets/bouncer-tokens.json`): the token file, `<token-file>.lock`, and in the token file's folder `bouncer-refresh.<provider>.lock` and `recovery/`
  - `~/.local/state/databeets/bouncer.sock.lock`
  - macOS Keychain (e.g. `/usr/bin/security` and login keychain)
- **No TCP admin secret & zero secrets in browser:** There is no TCP admin bearer secret. Browser UI sessions hold a 12-hour Bearer token in `sessionStorage` (zero cookies, strict same-origin `Origin` for mutations), cannot mint login codes, cannot configure `stdio` providers or `command`/`args`/`env`/`cwd`/`secret_env`, and cannot submit `token`, `client_secret`, or static auth credentials. `stdio` providers and secrets are accepted only via `bouncer.toml` or CLI over `bouncer.sock`.
- **Write-only secrets & multi-form scrubbing:** Credentials enter only via clipboard (`--token-clipboard`, `--client-secret-clipboard`, `auth set --from-clipboard`), stdin, or OAuth callback — never via `argv` or `bouncer.toml`. A single-pass Wu-Manber multi-pattern redactor scrubs literal (≥8 chars), JSON-escaped, URL-encoded (including lowercase and double-encoded), base64 (all alignments), and hex forms plus `stdio` `env` values and grant-token shapes across values and object keys.
- **Connect-time DNS/IP pinning & redirect protection:** Upstream hosts are resolved at connect time, validated against link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `instance-data`, etc.), unspecified, multicast, and reserved ranges, and pinned directly while preserving `Host` and TLS SNI. Admin-entered provider URLs allow `https://` to public or private RFC1918/ULA hosts (`http://` is loopback-only). Upstream-discovered OAuth endpoints block private RFC1918/ULA and CGNAT IPs and require `https://` outside loopback. HTTP 3xx redirects and system proxies (`ProxyHandler({})`) are disabled.
- **HTTP, TLS & starvation hardening:** Loopback bind enforced by default (`--allow-remote-bind` required otherwise); strict loopback `Host` check on `/health`, the Web UI and `/admin/*` over TCP (two `Host` headers get `400`). `/mcp` checks the grant token and, when present, the `Origin` header, but not the `Host` header or the caller's address, because containers reach Bouncer through a non-loopback name such as `host.container.internal`; the grant token is the access control for `/mcp` (a `[server] mcp_allowed_hosts` list is planned). `Origin` checks on `/admin/*`; `Transfer-Encoding` and invalid/duplicate `Content-Length` rejected; replies sent before the request body is read (`401`, `403`, `429` and similar) go out at once, and the server then discards the unread body for at most 0.25 s, with at most 4 such discards at a time across TCP and the Unix socket, so the client normally sees the reply instead of a reset and slow senders cannot hold workers; unread bytes force `Connection: close`; when the TLS worker pool is full a new TLS connection is closed without a reply; every reply (JSON, HTML, empty, event stream, redirect and the early `408`/`503` replies) carries `X-Content-Type-Options: nosniff`; per-connection TLS handshake (`do_handshake_on_connect=False`), 5s wall-clock header deadline, wall-clock body deadline, JSON nesting depth cap (`64`), dedicated 16-worker Unix admin pool, SSE stream caps (`2`/grant, `16` total), and 4 MiB upstream response cap; per-request nonce CSP, `X-Frame-Options: DENY`, and zero `innerHTML`.
- **Locked-down provider registry:** Pass `--no-dynamic-providers` (or `allow_dynamic_providers = false`) to disable runtime `POST/DELETE /admin/providers`.
- **Same-user threat boundary (honest limit):** Unsandboxed processes running as your OS user can still access the Unix socket, config/state files, and Keychain items created via `/usr/bin/security`. Bouncer is a **hard security boundary** for **sandboxed agents** (with the deny list above enforced) and a **guardrail against accidental writes and mistakes** for unsandboxed local agents.

## Credential Storage & Companion Apps

- **Bound to one provider:** A stored credential is bound to the provider's MCP URL (for a `stdio` provider, to `stdio:<name>`) and is checked before every send, so it is never sent to another URL; a credential whose binding does not match the provider is refused. Signing in again reuses the OAuth client registered at the last sign-in instead of registering a new one, when the stored record was issued by the same authorization server and for the same redirect URI. A sign-in on another redirect URI (the Web UI after `bouncer auth login`, which listens on a port of its own) registers a new client, as does one over a record from v0.1.2 or earlier, which does not say which redirect URI its client has; a server without dynamic registration is still tried with the stored client. A record matches when its own URL equals the provider URL and its `resource` is that URL or a parent path on the same origin (`https://host` and `https://host/api` cover `https://host/api/mcp`; `https://host/api2`, another port, host or scheme do not). A record with no URL matches nothing, and an older record with only a `resource` matches only that exact URL. Discovery is stricter (see the OAuth lifecycle above) and accepts only values that also pass this rule. A new sign-in never reuses a client, client secret or step-up scope from a credential bound to another URL, and the offline `bouncer auth refresh` runs the same check before it spends a refresh token.
- **Logout:** `bouncer auth logout <provider>` deletes the stored token and revokes it at the provider (RFC 7009, same-origin endpoint, `5s` limit) also when the server is not running; when it could only delete the token locally it says so.
- **Step-up (more scope):** When an OAuth provider answers a call with `403` and `WWW-Authenticate: Bearer error="insufficient_scope"`, Bouncer does not retry and does not open a browser. The calling agent gets a tool error saying the provider must be signed in again with more scope, and the provider shows `status: "needs_scope"`, `needs_auth: true` and `required_scope` in `/admin/overview`, `/admin/health`, the Web UI and the Mac app. The next sign-in (Web UI, Mac app or `bouncer auth login`) asks for the configured scope plus the required one; a successful sign-in clears the state. Only the `scope` value is taken from the challenge (RFC 6749 scope tokens, at most 32 and 512 characters, otherwise ignored); the sign-in always goes to the provider's own discovered authorization server.
- **macOS Keychain:** Credentials are stored in macOS Keychain (`databeets.bouncer`, override via `--keychain-service`) via stdin-only `/usr/bin/security -i` with atomic versioned chunking (`chunked:v2:<ver>:<N>:<sha256>` across `<account>#v<ver>#c0..N-1`, each prefixed `b64:`). Manual self-test script: `uv run python scripts/keychain_selftest.py` (uses a temporary throwaway keychain and service `databeets.bouncer.selftest`; never touches `login.keychain-db` or `databeets.bouncer`; not run automatically by agents or the test suite).
- **Linux / fallback:** `--token-store auto` falls back to `0600` `~/.config/databeets/bouncer-tokens.json` (`--token-file <path>`, `fcntl.flock`, atomic writes). Suitable for a single-user laptop or encrypted dev VM, not a production cloud secret store.
- **Persistent named grants:** `~/.config/databeets/bouncer-grants.json` (`--grants-file <path>`, `0600`, `fcntl.flock`, server-lifetime `bouncer-grants.owner.lock`, SHA-256 token hashes only).
- **Companion macOS menubar app (`bouncer-mac` / `Bouncer.app`):** Published at [`github.com/databeets/bouncer-mac`](https://github.com/databeets/bouncer-mac) and in `databeets/tap` (`Casks/bouncer-mac.rb` `0.1.0`). Zero third-party dependencies, `LSUIElement`, talks exclusively over `bouncer.sock` with `lstat`/`getpeereid` checks, hardened runtime ad-hoc signing (`--options runtime`), strict loopback login URL validation, Homebrew vs custom launchd detection, and Live/Restart confirmations. Developer ID code signing (for tighter Keychain ACL isolation) is planned.

## Development & Tests

```bash
# Run without installing
uv run bouncer --help

# Run the self-contained end-to-end demo & benchmark (from a checkout only: `demo.py` and
# `mock_upstream.py` are development scaffolding and are left out of the installed package)
uv run python -m bouncer.demo

# Run the full unit test suite (always isolate HOME/XDG/BOUNCER_* in automated scripts)
uv run python -m unittest discover -s tests -t . -v

# Manual macOS Keychain self-test (owner-run only; uses throwaway keychain)
uv run python scripts/keychain_selftest.py
```

## License

[MIT](LICENSE) — Copyright (c) 2026 Dmitry Kachaev.
