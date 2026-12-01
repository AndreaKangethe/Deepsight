# DEEPSIGHT handoff — version 1.1.1

Product: **DEEPSIGHT** · Slogan: **See beyond the surface.**
MACHINE LEARNING-DRIVEN ATTACK SURFACE INTELLIGENCE AND VULNERABILITY MANAGEMENT PLATFORM

`ASIVM` (Attack Surface Intelligence and Vulnerability Management) is only a technical compatibility prefix
(`ASIVM_*` environment variables, `asivm` database and logger names).

## Read in this order
1. `README.md` — run, lab, configuration, deployment notes, checks, documentation map.
2. `docs/ARCHITECTURE.md` — layers, data flow, trust model, storage, API groups, how to extend.
3. `docs/IMPLEMENTATION_STATUS.md` — what is implemented and measured (Status) vs. planned (Roadmap).
4. `docs/QA.md` — current results (section 0), history, open issues.
5. `CHANGELOG.md` — what changed, newest first.

## State of the work
- Prototype of selected parts of the DEEPSIGHT vision. Keep the vision and the prototype's demonstrable behaviour separate in
  every document: capabilities not yet built are described in the future tense, not as defects.
- Verified on 1 December 2026: 108 tests pass on SQLite; Ruff, Python compileall, JavaScript syntax and diff checks pass. Browser smoke checks exercised administrator user creation/edit, System, Operations, Settings and Webhooks tabs, expanded search, reports and integrations; no browser console errors or warnings.
  PostgreSQL, Docker and production deployment checks remain unverified. See `docs/QA.md` section 0.
- Interface: Monitor (Overview, Work queue, Assets, Findings, Infrastructure), Analyze (Intelligence, Coverage, Effectiveness, Investigations, Reports),
  Platform (Integrations, Global search, Administration) and the assistant panel. New installations are empty.
  `/api/effectiveness` and `/api/coverage/*` also back their corresponding UI pages. Administration now includes System, Users, Audit, Operations, Settings and Webhooks tabs for administrators.

## Open items
1. **Not re-run since the original 1.1.0 pass:** PostgreSQL suite, Docker image build and compose stack, the four-container lab,
   full browser walkthrough, backup/restore, load and evaluation scripts. A focused browser smoke test covered the updated pages.
   The saved Docker build log came from a `Dockerfile.qa`
   that is not in this repository; run `docker build -t deepsight:1.1.1 .` to confirm the shipped `Dockerfile`.
2. **No real-world validated KEV model.** An experimental pipeline now evaluates NVD/KEV candidates; it is uncalibrated and not part of contextual risk. Contextual risk remains an explainable weighted heuristic (see Status).
3. **Small, synthetic validation sets.** Identity (16 pairs), anomaly (12 events), assistant (4 questions), load (up to 5,001 assets).
4. **Not exercised:** KEV/NVD/EPSS network sync, Claude assistant mode, webhooks to a real receiver, multi-replica operation, PostgreSQL and Docker for the current branch.

## Development and change policy
All parts of DEEPSIGHT are open to improvement, including the web interface, Administration, authentication, sessions,
tokens, password handling, roles, permissions, APIs, database models, integrations, scanning, ML and deployment.
There is no permanently protected code area and no baseline comparison that blocks intentional changes.

Changes must still be deliberate and evidence-led. Preserve user data and existing contracts where practical; document
intentional migrations or breaking changes; review security and privacy implications; add or update automated tests; and
run the relevant regression, dependency, deployment and browser checks before release. Authentication and authorization
changes require particular care because they affect every account and protected operation. Never weaken security merely
to make a feature easier to use.

The supplied archive contained no database; no user data or credentials are included in this package.
