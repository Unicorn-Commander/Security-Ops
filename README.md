# Security-Ops

Security-Ops is a self-hosted console and API for authorized penetration testing, for a small company and the AI agents it runs. Nothing is scanned until an engagement, an in-scope target, and a current attestation all pass the authorization gate, and the same gate applies to a person in the console and to an agent on the MCP server.

Use it only on systems you own or have written permission to test. A scan needs an active engagement, an in-scope target and a current attestation of that authority. See [Authorized use](SECURITY.md#authorized-use) in SECURITY.md.

## What it does today

- A server-side authorization gate. `app.authz.gate.enforce_scope` runs before any run row is created. The engagement must be active and unexpired, the target in scope and not excluded, and covered by an attestation that is still valid. Each decision appends one audit row.
- Attestation before a target is scannable. Live proof methods check a DNS TXT record, a file at a well-known path, or a response header; manual declaration methods are also available. Registration alone never authorizes a scan.
- Eight scan engines behind one gate. Strix, Nuclei, ZAP, Naabu, Gitleaks, Trivy, Opengrep, and Prowler are selected per run and all pass through the same scope check and audit trail.
- An audit log you can export. Audit events form a SHA-256 hash chain, and `GET /api/v1/compliance` exposes that trail for the caller's organization. Compliance maps the trail onto four control statements (two SOC 2, two HIPAA) and reports whether the chain still verifies.
- An MCP server for agents. Twenty-six tools over stateless streamable HTTP at `/mcp` reuse the same service layer as the HTTP API, so an agent cannot go around the gate.
- Multi-tenant scoping. Core routes resolve the caller's organization and filter or check `org_id`; Postgres row-level security policies on the core tables use `app.current_org_id` and expose no tenant rows when the variable is unset.
- Stop switches. An engagement emergency stop or `SECOPS_EMERGENCY_STOP_ALL` blocks new runs, and the runner checks emergency stops before spawning an engine.
- Findings triage. Findings are deduplicated by fingerprint within an engagement, and a person or agent can mark them new, verified, false positive, or remediated. When `SECOPS_BRIGADE_BASE_URL` is configured, a new or verified finding can be handed to Unicorn Brigade for remediation.

## Part of Unicorn Commander

Security-Ops is one app in Unicorn Commander. It signs in through the suite Keycloak realm and exposes MCP tools for agents.

## Run it yourself

Docker Compose runs three services on a dedicated bridge network: the API, a Postgres 16 database, and the React console.

```bash
cp .env.example .env
```

The example has working defaults for local Docker; the two settings below enable local sign-in bypass. The app reads its configuration from variables with the `SECOPS_` prefix, defined in `app/core/config.py` and listed in `.env.example`. For a local console without suite sign-in, set:

```bash
SECOPS_ENVIRONMENT=development
SECOPS_AUTH_BYPASS=true
```

The bypass is honored only in the development environment. Then:

```bash
make build
make up
make seed
```

`make seed` loads a pilot organization, registers a target with an attestation, creates an active engagement, and demonstrates the gate with an in-scope and an out-of-scope URL. It does not launch a scanner.

- Console: http://localhost:8131/overview
- API health: http://localhost:8130/health

Scanning needs the separate runner image built from Dockerfile.runner (build context is the repository root). This Compose file does not include it.

## Multi-user and multi-tenant

The code scopes work to organizations at two layers:

1. Application. Core routes resolve the caller's organization, then filter lists or check a loaded row's `org_id`. A cross-organization id is a 404.
2. Postgres. Migrations enable and force row-level security on the core tables, comparing `org_id` to `app.current_org_id`, a variable the request sets after the organization is known and clears on teardown. With no variable set, those policies expose no tenant rows.

Rows in `organizations` have no policy, so the slug lookup can run before the variable exists. Personal access tokens and the run queue do not have a row-level security policy; treat a direct database login as privileged. The stock database role is a superuser, which skips row-level security, so connect the API as a non-superuser role before you rely on the policies.

## Hosted version

Hosted by Magic Unicorn at https://unicorncommander.ai.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The unit suite uses SQLite and needs no container:

```bash
pip install -r requirements.txt -r requirements-dev.txt
make test
```

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Security-Ops is licensed under the Apache License 2.0, see [LICENSE](LICENSE). Attribution is in [NOTICE](NOTICE). "Magic Unicorn", "Unicorn Commander" and the app names and logos are trademarks; see [TRADEMARKS.md](TRADEMARKS.md).
