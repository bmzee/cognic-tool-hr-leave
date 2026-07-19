# Cognic HR Leave

`cognic-tool-hr-leave` is a governed MCP action pack for an employee to apply
their own leave after AgentOS approval. It exposes one public tool:

```text
apply_leave(start_date, end_date, leave_type, reason?)
```

Employee identity is never caller supplied. The pack verifies the kernel's
short-lived twelve-claim RS256 action-context token, hashes its issuer-qualified
`sub`, resolves that reference through `hr_app.subject_employee`, stamps the
same 64-hex reference into Oracle with `DBMS_SESSION.SET_IDENTIFIER`, and calls
only the definer-rights `hr_app.apply_leave` procedure with bound parameters.
The proxy identity is `cognic[an_hr_writer]`; it holds `EXECUTE` on the
procedure and no table DML privilege.

The action-context JTI is atomically claimed in a persisted SQLite table. Set
`COGNIC_ACTION_REPLAY_DB` to an absolute path on durable, single-writer-safe
storage shared by every replica of this pack. The business idempotency key is
kernel-derived and enforced independently by Oracle's unique constraint;
procedure replay returns the original request ID.

## Runtime configuration

Required in production:

- `COGNIC_ORACLE_DSN`
- `COGNIC_ORACLE_USER` (the proof uses `cognic`)
- `COGNIC_ORACLE_PASSWORD_FILE`
- `COGNIC_ACTION_REPLAY_DB`
- `COGNIC_ACTION_CONTEXT_PUBLIC_KEYS` (comma-separated PEM paths)
- `COGNIC_OAUTH_ISSUER`
- `COGNIC_OAUTH_JWKS_URI`
- `COGNIC_OAUTH_AUDIENCE`

The default OAuth scope is `hr_leave.write`. Plaintext
`COGNIC_ORACLE_PASSWORD` is refused. `COGNIC_AUTH_MODE=dev_insecure` is
accepted only with `COGNIC_ENV=dev`.

## Release custody

The protected `sign-and-publish` workflow is held behind the GitHub
`release` environment. Before the first release, a maintainer must provision
that environment's signing secrets and commit the matching `cosign.pub` trust
root. The workflow verifies that the private key derives exactly that public
key before it builds, signs, verifies, and publishes.
