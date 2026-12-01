# DEEPSIGHT architecture

How the prototype is organised and where each part of the vision lives in the code. For what is implemented and how well it was tested, see [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). This page describes structure only and makes no accuracy claims.

## 1. The idea in one paragraph

DEEPSIGHT turns fragmented security observations into one evolving model of an organization's infrastructure. Evidence comes in from many sources, is normalized, is resolved to a single identity per asset, is recorded over time, is matched against security intelligence, is scored for contextual risk, and is explained to analysts, who give feedback. The cycle is **Discover → Understand → Learn → Correlate → Predict → Explain → Improve**.

## 2. Three pillars

| Pillar | What it does | Main code |
|---|---|---|
| Asset Intelligence | Discovery, cross-source identity resolution, relationships, history | `connectors/`, `normalize.py`, `engines/identity.py`, `engines/state.py`, `engines/graph.py`, `freshness.py` |
| Machine Learning Intelligence | Identity matching, anomaly detection, contextual risk, change and relationship intelligence | `engines/ml.py`, `engines/identity.py`, `engines/anomaly.py`, `engines/risk.py`, `evaluation.py` |
| AI-Assisted Security Operations | Natural-language investigation grounded in stored evidence; supports analysts and never acts for them | `assistant.py`, `remediation.py`, `workqueue.py`, Investigations in `api.py` |

## 3. Eight layers and where they live

```
 sources ─► 1 Collection ─► 2 Processing ─► 3 Asset intelligence ─► 4 Security intelligence
                                                    │                         │
                                                    ▼                         ▼
                              7 Application services ◄── 6 Risk ◄── 5 ML intelligence
                                       │
                                       ▼
                              8 Presentation (web UI, reports, API)  ──►  analyst feedback ──► 5
```

| # | Layer | Modules |
|---|---|---|
| 1 | Collection and integration | `connectors/` (file importers, HTTP JSON poller, TCP-connect discovery), `collector.py`, `jobs.py` (durable worker), scheduler loop in `main.py` |
| 2 | Processing and normalization | `normalize.py` (validation, quality flags), `pipeline.py` (persist first, then process) |
| 3 | Asset intelligence | `engines/identity.py`, `engines/state.py` (identifiers, services, lifecycle, change log), `engines/graph.py`, `freshness.py`, `retention.py` |
| 4 | Security intelligence | `engines/intel.py` (catalog, version matching, KEV, NVD, EPSS), `engines/iot.py`, `coverage.py` (CPE matching, CMDB reconciliation) |
| 5 | ML intelligence | `engines/ml.py` (model registry), `engines/anomaly.py`, identity model in `engines/identity.py`, `evaluation.py` |
| 6 | Risk intelligence | `engines/risk.py`, `remediation.py`, `workqueue.py` |
| 7 | Application services | `api.py` (84 routes under `/api`), `services.py` (read models, reports), `assistant.py`, `notifications.py`, `security.py`, `observability.py` |
| 8 | Presentation | `static/` (single-page dark SOC interface, offline Swagger UI at `/api/docs`) |

Layers are logical. They run in one process, not as separate microservices.

## 4. Data flow for one observation

1. A connector produces raw records. The pipeline **persists the raw observation first** with status `received`, so nothing is lost if later steps fail. Failed observations can be reprocessed.
2. `normalize.py` validates the record, clamps field sizes, scrubs unsafe characters and attaches **quality flags** (invalid, missing, stale, future-dated, duplicate, unverified source).
3. `identity.py` generates candidates through indexed hostname blocking and scores them with a logistic model plus hard rules. The outcome is one of **confirmed / probable / unresolved / potentially separate**. Probable matches wait for an analyst.
4. `state.py` updates identifiers, services, software, configuration, relationships and lifecycle, and writes every difference as a `Change`.
5. `intel.py` and `iot.py` match services and software to catalog entries and apply configuration policies to produce **findings**.
6. `anomaly.py` turns changes into a vector and scores it with an Isolation Forest.
7. `risk.py` computes the contextual score with its factors, confidence and basis.
8. The result is available to the interface, reports, assistant and webhooks.

One process serializes identity resolution with an in-process lock, so run **one application replica**.

## 5. Trust model: keep evidence classes apart

The platform keeps these distinct in storage and in the interface:

| Class | Example | Rule |
|---|---|---|
| Raw observation | The original scanner or API record | Kept as received; archived after the retention window, never edited |
| Normalized observation | The same record after validation, with quality flags | Derived, reproducible |
| Observed | A scanner reported a CVE | Still subject to source quality and age |
| Inferred | A service version matched a catalog entry; an unsafe IoT setting | Verify before acting |
| ML-predicted | An anomaly score; an EPSS value | Never shown as a confirmed event |
| Analyst-validated | A reviewer's decision | A human judgment, not a new scan |

Further rules enforced in code: identity decisions keep their evidence and confidence and are reversible from a saved snapshot; contextual risk is shown beside CVSS and is not a probability of compromise; "no vulnerability detected" requires a recent, successful, explicitly scoped assessment and is separate from "not recently assessed"; a finding closes only through a newer verification observation that covers it.

## 6. Storage

One relational database (SQLite by default, PostgreSQL in `docker-compose.yml`) holds users, assets, identifiers, observations, services, software, vulnerabilities, findings, relationships, changes, anomalies, risk assessments, identity decisions, investigations, model runs, settings, webhook deliveries, background jobs and the audit log (24 tables in `models.py`). History lives in the same store as timestamped rows. Relationships are queried as a graph with NetworkX. Raw payloads can be archived by `retention.py`. There is deliberately no separate time-series or graph database; add one only when measurements show a need.

## 7. Asset lifecycle

Asset status is one of `discovered`, `active`, `changed`, `inactive`, `unreachable` or `retired`. Identity is tracked separately (confirmed, probable, unresolved, potentially separate), so an asset whose identity is unsettled is shown as unresolved without losing its lifecycle state. An analyst can set an asset to `active` or `retired`. The **Lifecycle sweep** moves long-unseen assets to inactive according to `ASIVM_INACTIVE_AFTER_HOURS`; it does not rescan them.

## 8. Security design

Roles are Administrator, Analyst, Manager and Read-only. Sessions use signed bearer tokens. Passwords are salted PBKDF2 hashes. Integration secrets are encrypted with a key derived from `ASIVM_SECRET_KEY`. Actions are written to the audit log. Requests are rate limited, and the interface is served with a strict Content-Security-Policy. HTTP collectors refuse loopback, link-local and cloud-metadata destinations. TCP discovery needs an explicit authorization flag and an allowed-CIDR list. The assistant is read-only and treats asset text as untrusted data.

Not provided by the application: TLS termination, SSO and MFA. Put it behind a reverse proxy that terminates TLS. Authentication, sessions, tokens, passwords, roles and access control are normal areas for future engineering improvements; changes must preserve or strengthen security, include migration and compatibility planning where needed, and be covered by focused security and regression tests.

## 9. API groups

All routes are under `/api` and are documented at `/api/docs`.

| Group | Examples |
|---|---|
| Auth and users | `/auth/login`, `/auth/me`, `/roles`, `/users` |
| Assets and evidence | `/assets`, `/observations`, `/identity/decisions`, `/changes`, `/graph`, `/relationships` |
| Findings and remediation | `/findings`, `/findings/{id}/verify`, `/findings/{id}/what-if`, `/remediation/metrics`, `/work-queue`, `/bulk-triage` |
| Intelligence | `/vulnerabilities`, `/intelligence`, `/intelligence/epss-sync`, `/anomalies`, `/risk-assessments`, `/ml/models`, `/ml/evaluate`, `/ml/kev-association/{cve}` |
| Investigations and assistant | `/investigations`, `/assistant/query`, `/assistant/suggestions` |
| Integrations | `/connectors`, `/integrations`, `/integrations/{id}/collect`, `/integrations/{id}/import` |
| Reports and search | `/overview`, `/reports/{kind}`, `/search`, `/saved-filters` |
| Operations | `/health`, `/metrics`, `/system/status`, `/jobs`, `/audit`, `/webhooks/*`, `/settings/assessment-age` |

`/effectiveness` and `/coverage/*` have dedicated Analyze pages. The reports API does not yet include their full datasets. EPSS's automatic daily feed update is opt-in via `ASIVM_EPSS_AUTO_SYNC`.

## 10. Extending

- **New file format:** add a parser in `connectors/mappers.py`, a `_Upload` subclass in `connectors/__init__.py`, and a fixture test.
- **New policy finding:** add a rule in `engines/iot.py` and a test for it.
- **New risk factor:** add a weight and label in `engines/risk.py`, keep it explainable, and update the factor list in the user manual.
- **New report:** add it to `services.REPORTS` with scope, sources and limitations.
