# multi-dbs-mcp

<!-- mcp-name: io.github.ergurjeetgrewal/multi-dbs-mcp -->

<p align="center">
  <img src="assets/logo/wordmark.svg" alt="multi-dbs-mcp" width="400">
</p>

[![PyPI version](https://img.shields.io/pypi/v/multi-dbs-mcp)](https://pypi.org/project/multi-dbs-mcp/)
[![npm version](https://img.shields.io/npm/v/multi-dbs-mcp)](https://www.npmjs.com/package/multi-dbs-mcp)
[![multi-dbs-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/ergurjeetgrewal/multi-dbs-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ergurjeetgrewal/multi-dbs-mcp)
[![Multi Dbs MCP server](https://mcprush.com/badge/multi-dbs-mcp/score.svg)](https://mcprush.com/to/multi-dbs-mcp?ref=badge)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/pypi/pyversions/multi-dbs-mcp)](https://pypi.org/project/multi-dbs-mcp/)

**Local MCP server for MySQL, Postgres, and SQL Server** — resolve connections, run reads with policy guards, and gate writes behind human approval popups plus a local Admin UI for credentials.

No Docker required for day-to-day use. No cloud account. Your machines, your databases.

> **TODO:** Demo GIF — `init` → Admin UI → agent read → write attempt → approval popup → audit entry. Replace this block with `![Demo](docs/demo.gif)` when recorded.

## Quick start

Requires **Python 3.11+**. The `npx` path also needs Node 18+ (it launches the PyPI package via `uv`/`uvx`).

**Fastest (Cursor / Claude / VS Code):**

```bash
npx -y multi-dbs-mcp init --ide cursor
```

Reload MCP in your IDE, then open the Admin URL printed by init and add database infras under **Infras**.

**Python installs (same server, no Node):**

```bash
pipx install multi-dbs-mcp
multi-dbs-mcp init --ide all
```

```bash
# with uv: https://docs.astral.sh/uv/getting-started/installation/
uv tool install multi-dbs-mcp
# one-off, no install:  uvx multi-dbs-mcp init --ide cursor
```

Published entry points: **`multi-dbs-mcp`** and **`multi-dbs-mcp-admin`** (PyPI console scripts / npm bin). Legacy aliases `db-mcp` / `db-mcp-admin` still work but are not the install name — **do not** `pip install db-mcp` (that is a different PyPI project).

## MCP client config (manual)

`init` writes user-level configs automatically. To wire by hand, use the same shape `init` generates ([`db_mcp/admin/ide_mcp.py`](db_mcp/admin/ide_mcp.py)). Set `DB_MCP_HOME` to a writable directory (default after install: `~/.db-mcp`).

**Cursor** — `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "multi-dbs-mcp": {
      "command": "npx",
      "args": ["-y", "multi-dbs-mcp", "--transport", "stdio"],
      "env": {
        "DB_MCP_HOME": "/home/you/.db-mcp",
        "DB_MCP_INFRA_SOURCE": "db",
        "DB_MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

**Claude Desktop** — `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows: `%APPDATA%\Claude\claude_desktop_config.json`; Linux: `~/.config/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "multi-dbs-mcp": {
      "command": "npx",
      "args": ["-y", "multi-dbs-mcp", "--transport", "stdio"],
      "env": {
        "DB_MCP_HOME": "/home/you/.db-mcp",
        "DB_MCP_INFRA_SOURCE": "db",
        "DB_MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

**VS Code** — user `mcp.json` (macOS: `~/Library/Application Support/Code/User/mcp.json`; Windows: `%APPDATA%\Code\User\mcp.json`; Linux: `~/.config/Code/User/mcp.json`):

```json
{
  "servers": {
    "multi-dbs-mcp": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "multi-dbs-mcp", "--transport", "stdio"],
      "env": {
        "DB_MCP_HOME": "/home/you/.db-mcp",
        "DB_MCP_INFRA_SOURCE": "db",
        "DB_MCP_TRANSPORT": "stdio"
      }
    }
  }
}
```

After `pipx` / `uv tool install`, you can use `"command": "multi-dbs-mcp"` with `"args": ["--transport", "stdio"]` instead of `npx`.

## What it does

1. **`list_infras` / `resolve_connection`** — pick an infra (direct or catalog multi-tenant) and get a short-lived `connection_ref` (no passwords in tool output).
2. **Reads** — `execute_sql` on `connection_ref` when policy classifies the statement as a read.
3. **Writes** — `submit_sql_for_review` → **`approve_review`** (human elicitation popup) → **`execute_approved_sql`** (second popup before the database runs).
4. **Procedures** — allowlisted `CALL`/`EXEC` only via `submit_procedure_for_review` → **`approve_procedure`** → **`execute_approved_procedure`** (scale check + two human popups). Manage the allowlist in Admin **Policy**.
5. **Performance** — `start_query_session` / `end_query_session` (optional `client_key` for concurrent clients); pass `session_id` on executes; inspect with `get_query_performance` / `compare_query_performance` or Admin **Performance**.

Helpers: `classify_sql`, `explain_sql`, `lookup_targets`, `ping_connection`, `search_audit`, `get_admin_url`.

Defaults and limits come from [`config/policy.yaml`](config/policy.yaml); curated overrides are editable in Admin **Policy** (SQLite merge + live reload when Admin is mounted on the MCP process).

## MCP tools

| Tool | Purpose | Access |
|------|---------|--------|
| `list_engines` | Supported database engines | Read-only metadata |
| `get_admin_url` | Local Admin UI URL / reachability | Read-only metadata |
| `list_infras` | Configured infras + policy summary | Read-only metadata |
| `get_infra` | One infra’s safe metadata | Read-only metadata |
| `resolve_connection` | Build `connection_ref` | Read-only setup |
| `lookup_targets` | Search catalog targets | Read-only metadata |
| `ping_connection` | `SELECT 1` health check | Read-only |
| `classify_sql` | Classify SQL without executing | Read-only |
| `explain_sql` | Plan / estimate without full execute | Read-only |
| `execute_sql` | Run SQL (read fast path; writes / CALL return gated codes) | Read path; write/proc blocked |
| `submit_sql_for_review` | Safety review → `review_id` | Prepares write |
| `approve_review` | Human approval (elicitation) → `approval_token` | Write gate |
| `execute_approved_sql` | Run reviewed write after second human confirm | **Destructive** (DB write) |
| `submit_procedure_for_review` | Allowlist + scale review for CALL/EXEC | Prepares procedure |
| `approve_procedure` | Human approval for procedure review | Procedure gate |
| `execute_approved_procedure` | Run approved CALL/EXEC after second confirm | **Destructive** (DB exec) |
| `start_query_session` / `end_query_session` | Open/close timed performance session | Metadata |
| `get_query_performance` / `compare_query_performance` | Session runs / side-by-side timings | Read-only metadata |
| `search_audit` | Query SQLite audit log | Read-only metadata |

## Safety model

Safety is enforced in layers before any statement hits your databases:

**Policy (class → allow/deny)** — [`config/policy.yaml`](config/policy.yaml) and [`db_mcp/safety/policy.py`](db_mcp/safety/policy.py). By default `allow_writes: false`, and classes `ddl`, `admin`, and `unknown` are denied. Reads are allowed on read-role infras; writes require a write-role infra *and* `allow_writes: true` (still subject to review below).

**Statement guards** — [`db_mcp/safety/guards.py`](db_mcp/safety/guards.py): single-statement only, `LIMIT` required on `SELECT`, optional `SELECT *` ban, per-minute rate limit, timeout/row caps (tighter in `prod` / `review` environments), optional explain cost gate.

**Write review** — [`db_mcp/safety/review.py`](db_mcp/safety/review.py): `submit_sql_for_review` scores dangerous patterns (e.g. unqualified `UPDATE`/`DELETE`, injection-like text, disallowed classes). Verdicts: `deny`, `needs_approval`, or `allow`. For configured environments (`review`, `prod` by default), writes need human approval even after a passing review.

**Human-in-the-loop execution** — [`db_mcp/server.py`](db_mcp/server.py): `approve_review` and `execute_approved_sql` use MCP **elicitation** popups (`HumanWriteApproval`). Agents cannot complete a write without a person checking **Approve** twice (review step + execute step).

**Hardening** — [`config/policy.yaml`](config/policy.yaml): procedure allowlists (unknown `CALL`/`EXEC` denied by default; allowlisted procs use the dedicated procedure tools), column redaction for sensitive names (`password`, `token`, `ssn`, …), SQLite **audit** log, and a **circuit breaker** on repeated errors. Edit allowlist and curated policy knobs in Admin **Policy** (stored as SQLite overrides).

**Credentials** — infra passwords live in a local SQLite control DB, encrypted with `DB_MCP_CREDS_KEY` from your data-home `.env` ([`db_mcp/auth/crypto.py`](db_mcp/auth/crypto.py)). They are not returned by MCP tools.

## Init flags

```bash
multi-dbs-mcp init --ide cursor
# or: npx -y multi-dbs-mcp init --ide all
```

| Flag | Meaning |
|------|---------|
| `--ide cursor` | `~/.cursor/mcp.json` |
| `--ide claude` | Claude Desktop config |
| `--ide vscode` | VS Code user `mcp.json` |
| `--ide all` | All of the above |
| `--port 8000` | Preferred Admin port (auto-fallback if busy) |
| `--seed path.yaml` | Optional infra shells ([`examples/infras.seed.example.yaml`](examples/infras.seed.example.yaml)) |

Admin URL later: `multi-dbs-mcp-admin admin-url` or `npx -y multi-dbs-mcp admin-url`.

## Config cheat sheet

| | |
|---|---|
| Data home | `DB_MCP_HOME` or `~/.db-mcp` (editable checkout uses repo root) |
| Control DB | `data/control.sqlite` under data home |
| Env file | `<data-home>/.env` |
| Admin | `http://127.0.0.1:$DB_MCP_PORT/admin` |
| PyPI / npm name | `multi-dbs-mcp` |
| Python import | `db_mcp` |
| GitHub repo | [`ergurjeetgrewal/multi-dbs-mcp`](https://github.com/ergurjeetgrewal/multi-dbs-mcp) |

## Requirements

- Python ≥ 3.11
- SQL Server: ODBC Driver 17/18 when you use SQL Server infras
- Network access to your databases
- `npx` path: Node 18+ and network for first-time `uv` / PyPI fetch

## Troubleshooting

| Issue | Fix |
|-------|-----|
| Tools missing in IDE | Re-run `multi-dbs-mcp init --ide <ide>`; reload MCP |
| Admin port busy | Init / sidecar picks a free port and updates `DB_MCP_PORT` |
| Decrypt / missing key | `multi-dbs-mcp-admin ensure-env` or `multi-dbs-mcp init` |
| Resolve / login failed | Admin → Infras → set username/password |
| SQL Server Windows auth | Run the IDE as the domain user that can reach the server |
| `npx` / `uvx` first run slow | Expected: downloads `uv` + wheel once; later uses cache |
| Wrong PyPI package | Install **`multi-dbs-mcp`**, not `db-mcp` ([unrelated project](https://pypi.org/project/db-mcp/)) |
| Old `multi-db-mcp` install | Uninstall `multi-db-mcp` before `multi-dbs-mcp` (same `db_mcp` import) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests target **`main-dev`**.

## Security

Report vulnerabilities via GitHub private reporting, or email **gurgrewal143@gmail.com** if that is unavailable — see [SECURITY.md](SECURITY.md).