# Administration hardening implementation plan

**Status:** Proposed; planning only. No application changes are included in this document.
**Scope:** Administrator account lifecycle, audit integrity and coverage, operational error exposure, list usability, and responsive verification.

This plan describes changes to the current DEEPSIGHT prototype. It is not a statement that these changes are already implemented.

## 1. Current-state verification

The current application has four roles: `administrator`, `analyst`, `manager`, and `readonly`. The API authorizes user creation, user listing, user updates, and audit-log reads to administrators. System status is available to administrators and managers. The browser administration page currently has System, Users, and Audit tabs for administrators; users and audit records are fetched as bounded lists without pagination controls.

Relevant implementation:

- `app/api.py`: `/api/health`, `/api/users`, `/api/users/{uid}`, `/api/audit`, and `/api/system/status`.
- `app/security.py`: `current_user`, `require`, role groups, and the `audit` helper.
- `app/models.py`: `User` and `AuditLog`.
- `app/static/app.js`: administration tabs, user creation form, and audit table.
- `tests/test_asivm.py` and `tests/test_presentation_interface.py`: existing authentication, role boundary, and health behavior coverage.

### Findings to address

1. **Last administrator protection:** an administrator cannot demote or disable their own account, but can change or disable another administrator without checking whether that would leave zero active administrators.
2. **Audit completeness and transaction boundary:** the audit helper commits independently. A business mutation and its audit event are therefore not necessarily atomic; a failure between the two commits can leave an unaudited change. Coverage is also not a complete record of security-relevant changes.
3. **Session lifecycle:** changing a password does not revoke already-issued JWTs. Authorization resolves the current user from the database, but an already-open browser can keep displaying role-dependent UI based on stale client-side state.
4. **Operational exposure:** `/api/health` is unauthenticated. Error-response behavior should be reviewed so database, integration, or internal exception details are not exposed to clients.
5. **Usability and verification gaps:** operational lists are capped or unpaginated, and mobile layouts have not been verified.

## 2. Goals and non-goals

### Goals

- Never permit an administrative change to leave the system without an active administrator.
- Make security-sensitive mutations and their audit records succeed or fail together.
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

## 3. Proposed API and behavior

Keep the existing user-management routes and response semantics where possible:

| Route | Current behavior | Planned behavior |
|---|---|---|
| `GET /api/users` | Administrator-only, returns every user. | Keep administrator-only; add validated `page` and `size` parameters and a stable ordering. Return `{total, page, size, items}`. |
| `POST /api/users` | Administrator-only user creation. | Preserve validation and `201`; write the audit event in the same transaction as the user row. Never record the submitted password or password hash. |
| `PATCH /api/users/{uid}` | Administrator-only role, active-state, and password updates; prevents self-demotion/disable. | Preserve the self-protection; reject a demotion or disable that would leave zero active administrators. Audit the changed fields, not secret values. |
| `GET /api/audit` | Administrator-only, `limit` up to 1000 with optional user/action filters. | Add validated `page` and `size` pagination, stable newest-first ordering, and retain useful filters. Return `{total, page, size, items}`. |
| `GET /api/health` | Unauthenticated readiness result. | Decide and document the intended deployment contract. Keep only minimal readiness details public if required by probes; protect or reduce operational detail. |
| Error responses | Normal framework/route errors may be visible to clients. | Return stable, non-sensitive client messages for unexpected server errors; retain diagnostic details in server-side logs with request correlation where available. Do not mask expected validation or authorization errors. |

### Last-administrator invariant

Perform the check and update in one database transaction. When a request would change an active administrator into a non-administrator or inactive user, count active administrators after the proposed change; reject the mutation if the count would be zero. Concurrent administrator updates must not bypass the invariant: use the repository's supported database locking/transaction strategy, and cover the chosen strategy with a concurrency-oriented test where feasible.

The invariant applies to all supported paths that update user role or active status, including self-service and administrative updates. User creation as administrator is still allowed. No user deletion route is introduced by this plan.

### Password/session invalidation

Add a per-user session version (or equivalent revocation value) to the user record and issued token. On password change, increment the version in the same transaction. Authentication must reject tokens whose version no longer matches the current user record. Existing role checks must continue to use the current database user, not trust a role claim from the token.

Refresh `/api/auth/me` when the browser regains focus or receives an authorization failure, and update role-dependent navigation/UI from the refreshed response. Avoid putting the user's password or any credential material in browser storage.

### Audit transaction and event policy

Refactor the audit helper so it can add an event to the caller's transaction without committing it. For each covered mutation, commit the data change and audit row together; on failure, roll both back. Do not silently drop audit failures.

Define a small, stable event vocabulary and minimum event fields: timestamp, actor, action, resource, outcome where relevant, and request source where available. At minimum, cover successful and failed authentication, user creation/update, password change, role/active-state change, and the existing security-relevant administrative mutations identified during implementation. Failed login events must not expose submitted passwords. User update events must not include passwords, password hashes, tokens, or integration secrets.

## 4. UI specification

- **Users tab:** server-paginated table with total count, page controls, and clear empty/loading/error states. Keep role and active-state labels readable; show last login and creation time if space allows.
- **User creation:** retain username/password/role validation and success/error feedback. Never echo the password in errors or audit content.
- **Audit tab:** server-paginated newest-first table, filters for actor and action, visible total/page information, and a detail view that safely renders structured event details. Do not inject event JSON as HTML.
- **Session freshness:** refresh current-user data when returning to an open tab; if access is revoked, clear local session state and return to sign-in.
- **Responsive behavior:** at narrow widths, tables must remain usable via deliberate horizontal scrolling or a compact row layout; forms and page controls must fit without overlapping or clipping. Keep controls keyboard accessible and label filters.

## 5. RBAC and audit verification matrix

| Capability | Administrator | Analyst | Manager | Readonly | Anonymous |
|---|---:|---:|---:|---:|---:|
| Read system status | Yes | No | Yes | No | No |
| List/create/update users | Yes | No | No | No | No |
| Read audit events | Yes | No | No | No | No |
| Use ordinary authenticated read routes | Yes | Yes | Yes | Yes | No |
| Perform analyst mutations | Yes | Yes | No | No | No |
| Read minimal health/readiness signal | To be decided per probe contract | To be decided | To be decided | To be decided | To be decided |

Tests must verify both allowed and denied access, including unauthenticated requests. Any future route added to the administrative surface must have explicit role expectations and a corresponding API test.

Audit tests must verify event presence for each covered operation, atomic rollback when the audit insert or transaction fails, correct actor/resource/action, and absence of password/hash/token/secret fields. The audit-list tests must cover filters, stable ordering, pagination boundaries, and maximum page size.

## 6. Dependency-ordered implementation tasks

1. **Confirm contracts and migration approach.** Decide `/api/health` exposure, pagination response compatibility, audit event vocabulary, and the session-version migration. Record any deployment-probe dependencies before changing behavior.
2. **Add focused regression tests.** Cover last-active-administrator protection, role access, existing-session revocation after password change, audit redaction/coverage, and audit transaction failure. Tests should fail against the current behavior where applicable.
3. **Implement administrator invariant.** Add a shared transactional guard to the user role/active update path; preserve self-demotion protection and reject the final-active-admin transition.
4. **Make audit writes transactional and complete.** Refactor the helper to avoid an internal commit, update covered mutation call sites, and verify rollback and secret redaction.
5. **Implement session invalidation.** Add the revocation version through the database migration and token lifecycle; refresh UI identity state from `/api/auth/me`.
6. **Harden health/error disclosure.** Implement the agreed probe contract and safe unexpected-error responses without weakening useful validation/authorization errors.
7. **Add list pagination and filters.** Update user/audit API response contracts, then update the administration UI and tests.
8. **Verify responsive and accessible behavior.** Exercise user/audit workflows at desktop and mobile viewport sizes, keyboard navigation, and loading/empty/error states.
9. **Run targeted and full regression checks.** Run affected API/UI tests, the complete Python test suite, static checks, and any documented browser checks. Update implementation status/QA documentation with actual results only after they are measured.

## 7. Test plan

### API and data integrity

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

### Browser

- Administrator can create a user, filter/page audit events, and see clear success/error feedback.
- Role changes and password resets are reflected in already-open sessions without allowing stale UI state to authorize server operations.
- At desktop and narrow mobile widths, admin tables, forms, filters, and pagination remain usable.
- Keyboard-only navigation and accessible labels work for tabs, filters, dialogs, and pagination.

### Regression

- Run the repository's documented test/build/static-check commands from `README.md`.
- The prior reported baseline was `pytest -q tests/`: 86 passed and 1 failed because `scripts/check_scope.py` was missing; excluding that single check yielded 86 passing tests. Reconfirm this baseline before implementation, then distinguish pre-existing failures from regressions.

## 8. Risks and open decisions

1. **Final administrator lockout:** transaction/isolation differences across SQLite and PostgreSQL can make a naïve count-then-update race-prone.
2. **Audit gaps or partial commits:** moving commit responsibility changes transaction boundaries at existing audit call sites and can expose hidden assumptions.
3. **Token revocation compatibility:** adding a user session version requires a migration and a deliberate policy for older tokens and existing deployments.
4. **Error and health contract:** reducing unauthenticated health details can break deployment probes; generic errors must not conceal operational failures from operators.
5. **List UX and scale:** pagination changes response shapes and frontend consumers; filters and details must avoid unbounded queries or leaking sensitive audit data.
6. **Mobile behavior:** current layouts have not been verified on mobile devices or small viewports.

Open decisions to settle before implementation:

- Should `/api/health` remain public with only a minimal readiness status, or require authentication in all environments?
- Should pagination be additive (preserve a legacy response mode) or may callers adopt the new response shape directly?
- What audit retention/export policy is required, and which actions are mandatory beyond the minimum list in this plan?
- Should a password reset also revoke every session by default? This plan assumes yes.
- What browser/viewport matrix is supported for responsive verification?
