# Administration hardening implementation plan

**Status:** Implemented on 2026-12-01. This file records the original plan and the delivered behavior.
**Scope:** Administrator account lifecycle, audit integrity and coverage, operational error exposure, list usability, and responsive verification.

These changes harden the existing DEEPSIGHT prototype; they do not add SSO, MFA, or tamper-proof audit storage.

## 1. Current state at plan creation

The current application has four roles: `administrator`, `analyst`, `manager`, and `readonly`. The API authorizes user creation, user listing, user updates, and audit-log reads to administrators. System status is available to administrators and managers. The browser administration page currently has System, Users, and Audit tabs for administrators; users and audit records are fetched as bounded lists without pagination controls.

Relevant implementation:

- `app/api.py`: `/api/health`, `/api/users`, `/api/users/{uid}`, `/api/audit`, and `/api/system/status`.
- `app/security.py`: `current_user`, `require`, role groups, and the `audit` helper.
- `app/models.py`: `User` and `AuditLog`.
- `app/static/app.js`: administration tabs, user creation form, and audit table.
- `tests/test_asivm.py` and `tests/test_presentation_interface.py`: existing authentication, role boundary, and health behavior coverage.

### Findings and resolutions

1. **Last administrator protection:** account updates and deletion serialize through a process lock, re-check the acting administrator after waiting, and lock active administrator rows where supported. A role/active-state change or deletion that would remove the last active administrator is rejected; administrators cannot delete their own account.
2. **Audit completeness and transaction boundary:** the audit helper no longer commits. Covered API mutations commit the audit row with the business change; manual observation submissions record their audit event with the durable receive transaction, and collection/import completion records share the completion transaction. Sensitive detail keys are recursively redacted.
3. **Session lifecycle:** JWTs contain a per-user session version. Password, role, or active-state updates increment it and revoke existing tokens. Deleted users' tokens stop resolving; newly created accounts receive a nonzero session version so reusing a deleted username cannot revive its old tokens. The browser refreshes identity on window focus; a revoked session returns to sign-in.
4. **Operational exposure:** public `/api/health` now returns only readiness status. Unexpected exceptions are logged with a request ID and return a generic response; integration, collection, job, webhook, and observation error fields no longer return raw exception text.
5. **Usability and verification gaps:** user and audit lists now have bounded server pagination and filters; the admin UI has page controls, detail disclosure, accessible tabs, and narrow-screen layout refinements.

## 2. Goals and non-goals

### Goals

- Never permit an administrative change to leave the system without an active administrator.
- Make security-sensitive mutations and their audit records succeed or fail together.
- Let administrators permanently delete accounts while preserving audit history and an active-administrator safeguard.
- Define and test the security-relevant audit events and prevent secrets/passwords from entering event details.
- Make password changes take effect for existing sessions and refresh the browser's displayed identity/role.
- Review operational endpoints and error responses for appropriate authentication and safe disclosure.
- Give administrators useful pagination and filtering for user and audit lists.
- Verify administration workflows at desktop and mobile viewport sizes.

### Non-goals

- Replacing the existing role model with fine-grained permissions.
- Adding SSO, MFA, external identity providers, or a full session-management service.
- Making the audit log tamper-proof against database administrators or providing a SIEM export.
- Changing unrelated asset, integration, or analyst workflows.

## 3. Implemented API and behavior

| Route | Implemented behavior |
|---|---|---|
| `GET /api/users` | Administrator-only; supports `page`, `size` (1–200), and a literal username substring filter `q`; stable ID ordering; returns `{total, page, size, items}` and clamps out-of-range pages. |
| `POST /api/users` | Administrator-only; preserves validation and `201`; commits the user and audit row together and never records password material. |
| `PATCH /api/users/{uid}` | Administrator-only; preserves self-demotion/disable protection, rejects last-active-administrator removal, and increments the session version when role, active status, or password changes. |
| `DELETE /api/users/{uid}` | Administrator-only; permanently deletes the account and audits the actor and target in the same transaction. Rejects self-deletion and removal of the last active administrator. A recreated username receives a fresh session version, so old tokens stay invalid. |
| `GET /api/audit` | Administrator-only; supports newest-first `page`/`size` (1–200), actor and action-prefix filters, and returns `{total, page, size, items}`. The legacy `limit` query parameter remains as an alias for `size`; clients must consume the paginated envelope. |
| `GET /api/health` | Remains unauthenticated for readiness probes, but returns only `{"status": "ok"}` or `{"status": "degraded"}` with the corresponding 200/503 status. |
| Unexpected errors | Return a generic 500 response with a correlation ID. Diagnostic stack details stay in server logs; expected validation and authorization errors retain their existing status and safe message. |

### Last-administrator invariant and transaction boundaries

The user-update and user-deletion paths revalidate the actor after serializing the mutation, lock active administrator rows on databases that support row locks, and check the proposed state before committing. This complements the existing single-application-replica deployment constraint and prevents concurrent changes in the supported deployment model from removing every active administrator.

User, integration, intelligence, settings, investigation, finding, and other covered request mutations stage audit entries in the same SQLAlchemy transaction. Password hashes, credentials, tokens, and secret-bearing keys are redacted recursively. Password, role, and active-state changes revoke existing sessions through the session version. Existing tokens that lack the new claim require the user to sign in again after migration.

### Password/session invalidation

The `users.session_version` field is added by schema migration 3 and included as the `sv` claim in issued JWTs. Authentication rejects missing or stale versions and continues to authorize against the current database user. Updating a user's password, role, or active status increments the version. Accounts created by administrators receive a fresh nonzero version, which prevents old tokens from becoming valid if a deleted username is later reused.

The browser refreshes `/api/auth/me` on window focus, and existing 401 handling clears revoked sessions. Passwords and credential material are not stored in browser session state.

### Audit transaction and event policy

The audit helper stages entries without committing. Covered mutations commit the data change and audit row together; on failure, the transaction is rolled back. Audit insertion errors are not silently ignored.

Recorded events include successful/failed authentication; user create/update; asset, observation, identity, finding, investigation, relationship, integration, and report activity; integration collection/import/test/queue; intelligence sync/import/rematch; lifecycle/reassessment; settings; and webhook dispatch. Entries include the actor, action, resource, timestamp, and request IP when available. Sensitive nested keys are recursively redacted; login failures never include submitted passwords.

## 4. UI specification

- **Users tab:** server-paginated table with total count, page controls, username search, role/active labels, last login, and creation time.
- **User creation:** retains username/password/role validation and success/error feedback; credentials are not echoed.
- **Audit tab:** newest-first pages, actor/action filters, total/page information, and escaped structured detail disclosure.
- **Session freshness:** refreshes current-user data on focus; revoked sessions return to sign-in.
- **Responsive behavior:** filter and create forms wrap at narrow widths; tables use the existing horizontal-scroll container. Tabs, filters, and pagination have accessible labels and keyboard operation.

## 5. RBAC and audit verification matrix

| Capability | Administrator | Analyst | Manager | Readonly | Anonymous |
|---|---:|---:|---:|---:|---:|
| Read system status | Yes | No | Yes | No | No |
| List/create/update users | Yes | No | No | No | No |
| Read audit events | Yes | No | No | No | No |
| Use ordinary authenticated read routes | Yes | Yes | Yes | Yes | No |
| Perform analyst mutations | Yes | Yes | No | No | No |
| Read minimal health/readiness signal | Yes | Yes | Yes | Yes | Yes |

RBAC tests verify allowed and denied access, including unauthenticated requests. Future routes on the administrative surface should continue to define explicit role expectations and matching API tests.

Audit tests verify event presence, atomic rollback when an audit insert fails, correct actor/action/resource, and absence of password/hash/token/secret values. Audit-list tests cover filters, stable ordering, pagination boundaries, page-size limits, and clamping.

## 6. Dependency-ordered implementation record

1. **Confirm contracts and migration approach — complete.** Health is public/minimal, paginated envelopes are the API contract, and migration 3 adds the session version.
2. **Add focused regression tests — complete.** Coverage includes concurrency, session revocation, redaction, audit rollback, pagination, health, and safe unexpected errors.
3. **Implement administrator invariant — complete.** User changes serialize and revalidate the acting administrator.
4. **Make audit writes transactional and complete — complete.** Covered mutation call sites now stage audit rows in the business transaction.
5. **Implement session invalidation — complete.** Password/role/active updates revoke prior tokens and the UI refreshes identity on focus.
6. **Harden health/error disclosure — complete.** Health exposes only readiness and operational failures use safe client messages with server diagnostics.
7. **Add list pagination and filters — complete.** The API and admin screens support bounded pages and filters.
8. **Verify responsive and accessible behavior — complete.** Browser smoke checks covered desktop and 390px mobile widths, keyboard-operable controls, and intentional table scrolling.
9. **Run regression checks — complete.** Results are recorded below.

## 7. Verification

Focused API/data-integrity tests cover:

- An administrator cannot demote or disable themself (existing behavior) or the last other active administrator.
- With two or more active administrators, demoting/disabling one succeeds and leaves at least one active administrator.
- Concurrent updates cannot leave zero active administrators.
- Non-administrators cannot list/create/update users or read audit events; anonymous requests receive the expected authentication response.
- A password change invalidates previously issued tokens for that user; unrelated users' tokens remain valid.
- Every covered mutation persists both the business change and audit event, or neither; simulated audit failure returns an error and leaves no partial mutation.
- Audit events exclude raw passwords, hashes, bearer tokens, and integration secret values.
- Unexpected server failures return safe client-facing messages while server logs retain enough diagnostic context.
- Health behavior matches the chosen deployment probe contract.
- User/audit pagination and filters return stable, correctly bounded results, including empty and out-of-range pages.

The browser UI was smoke-tested at 1280px desktop and 390px mobile widths. At 390px the document stayed 390px wide, filters fit, and the table remained inside a horizontally scrollable 356px container.

The user and audit lists expose labelled filters, keyboard-operable tabs and pagination, and escaped structured detail rendering. The tab refreshes `/api/auth/me` on focus; server authorization remains authoritative.

### Regression results

The obsolete protected-scope baseline test was removed: its `scripts/check_scope.py` helper was retired, and the project has no permanently protected code area or baseline comparison (see `HANDOFF.md`). At this plan's initial validation, the full suite reported 94 passed. The current suite result is in [QA.md](QA.md) section 0. Python lint, JavaScript syntax, whitespace checks, and targeted API/migration tests passed.

## 8. Remaining risks and decisions

1. **Deployment topology:** the protection combines process-level serialization and database row locks; it relies on the documented single application replica.
2. **Audit durability:** audit rows are transactional but are not cryptographically tamper-proof and have no retention/export policy.
3. **Session-version migration:** existing JWTs are intentionally invalidated on upgrade because they do not carry the new session-version claim.
4. **Health probes:** public health is deliberately minimal; deployments that relied on detailed scheduler/database fields must use authenticated `/api/system/status`.
5. **API response compatibility:** `/api/users` and `/api/audit` now return paginated envelopes. `/api/audit?limit=` remains a parameter alias, not a legacy list response.

Decisions made:

- Keep `/api/health` public and minimal for probes.
- Adopt the paginated response envelope; preserve only the `limit` parameter alias on audit queries.
- Revoke all of a user's sessions after password, role, or active-state changes.
- Retention/export policy and long-term supported browser matrix remain future operational decisions.
