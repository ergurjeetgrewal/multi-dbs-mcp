# Security Policy

## Supported versions

Security fixes are applied to the latest commit on `main` (and typically backported into active work on `main-dev` when needed).

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Use GitHub’s **private vulnerability reporting** for this repository:

https://github.com/ergurjeetgrewal/multi-dbs-mcp/security/advisories/new

If you cannot use that form, email **gurgrewal143@gmail.com** instead.

Include as much detail as you can (affected version/commit, reproduction steps, impact).

We aim to acknowledge reports within **7 days** and to share an initial assessment or remediation plan within **14 days**. Timing may vary with severity and complexity.

## Scope notes

`multi-dbs-mcp` stores encrypted database credentials locally and can execute SQL against configured infrastructures. Reports involving credential handling, unsafe defaults, or privilege escalation paths are especially welcome.

### Read-role engine guards

- **MySQL / PostgreSQL:** when an infra has `role: read`, the adapter enables a session read-only flag before running SQL. If that fails, execution is refused (fail closed).
- **SQL Server:** there is no portable session read-only switch; `role: read` relies on SQL classification and policy gates. Prefer least-privilege DB logins for SQL Server read infras.

### TLS defaults

- **Postgres:** `sslmode=prefer` by default (`DB_MCP_PG_SSLMODE` to override, e.g. `disable` for local).
- **MySQL:** TLS requested for non-loopback hosts (`DB_MCP_MYSQL_SSL=disable` or `require`).
- **SQL Server:** `Encrypt=yes`; `TrustServerCertificate=no` except loopback / `DB_MCP_SQLSERVER_TRUST_CERT=true`.

### Residual accepted risk

- Local Admin UI stays open (no login) but requires CSRF + loopback Host/Origin on mutations.
- Column redaction cannot cover all computed expressions; prefer least-privilege DB users.
- Approved writes are one-shot: a failed execute after claim does not reuse the same `review_id`.
