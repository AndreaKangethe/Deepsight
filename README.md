# DEEPSIGHT — See beyond the surface

**Machine Learning-Driven Attack Surface Intelligence and Vulnerability Management Platform** · version 1.1.1

DEEPSIGHT collects infrastructure evidence, resolves asset identity, records changes over time, matches vulnerability and IoT configuration findings, scores contextual risk, and supports investigation and evidence-gated remediation. It complements existing scanners, CMDBs and SIEMs rather than replacing them.

This repository is a **prototype** that implements selected parts of a larger product vision. [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) separates what runs today, how it was tested, and what is planned.

## Documentation map

| If you want to… | Read |
|---|---|
| Run it and use it | This page, then the [User manual](docs/USER_MANUAL.html) |
| Rehearse a full workflow end to end | [Operator walkthrough](docs/OPERATOR_WALKTHROUGH.html) |
| Understand how it is built | [Architecture](docs/ARCHITECTURE.md) |
| See what is implemented, measured and planned | [Implementation status](docs/IMPLEMENTATION_STATUS.md) |
| Review administrator hardening changes | [Administration implementation plan](docs/admin-implementation-plan.md) |
| See test results and open issues | [QA record](docs/QA.md) · [Validation](docs/VALIDATION.md) |
| Continue the work | [HANDOFF.md](HANDOFF.md) · [CHANGELOG.md](CHANGELOG.md) |

Markdown sources of the manual and walkthrough sit beside their HTML copies in `docs/`.

## Quick start (Docker)

```bash
cp .env.example .env
docker compose up --build -d
docker compose logs app
```

Open `http://localhost:8000` (or your `ASIVM_PORT`) and sign in as `admin`. If `ASIVM_ADMIN_PASSWORD` is empty, the generated password is printed once in the logs; set it in `.env` before the first start if you prefer your own. Set `ASIVM_SECRET_KEY` (`openssl rand -hex 32`) so sessions and stored integration secrets survive restarts. Data persists across restarts.

A new installation is empty. Build the inventory through **Integrations**: run an authorized TCP discovery or import a file (Nmap, CSV, AWS/Azure/OCI/Kubernetes JSON, scanner CSV/JSON, Trivy, Grype, generic observations).

API documentation is at `/api/docs` (bundled Swagger assets, no CDN). Sign in with `POST /api/auth/login` and use the returned Bearer token.

## Quick start (without Docker)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

SQLite data and the generated secret key live in `./data`. Run **one** application replica: identity resolution is serialized in process. The scheduler and durable worker run by default.

## Isolated working lab

To rehearse the normal workflow against reachable devices and prepared import files:

```bash
python3 scripts/start_lab.py
```

This starts the normal application with a separate empty database and an isolated lab. It creates no integrations, runs no scans and imports no evidence. Choose an administrator password of at least 12 characters at the hidden prompt, or set `ASIVM_ADMIN_PASSWORD`.

The launcher prints the application URL (default `http://localhost:8001`), device addresses, a TCP configuration, the HTTP receiver URL and the generated import directory. Then follow the [Operator walkthrough](docs/OPERATOR_WALKTHROUGH.html).

- **Docker lab:** emulated camera, Telnet and SSH devices plus a Mosquitto broker on a private network. No host ports are published, and a free private subnet is chosen so deployments do not collide.
- **Linux without Docker:** `python3 scripts/start_lab.py --local` uses four loopback emulators and a local HTTP feed; its MQTT device is a protocol stub.
- **Fresh deployment:** `--fresh --port 8002` starts a new one on a free port. Stopping preserves data; use the stop command the launcher prints.
- **Refresh the clean verification file** after importing changed evidence: `python3 scripts/prepare_imports.py --output data/deepsight-lab/imports --verification-only` (use the directory your launcher printed). This writes a file only; an analyst still imports it and uses its observation ID in **Verify and close**.
- **Automated rehearsal** through the ordinary APIs: `python3 scripts/run_scenario.py --url http://localhost:8001 --imports data/deepsight-lab/imports`. Use the manual controls for a first walkthrough.

The prepared organization history and assessments describe a controlled fictional environment, and the walkthrough explains their provenance. Live TCP collection reads current reachability from the lab itself. Practice exports are also under `samples/scenario/`; prefer the launcher's folder, which has correctly mapped addresses and current timestamps.

## Configuration

Set these in `.env` (Docker) or the environment. All are optional; `.env.example` lists the common ones with defaults.

| Setting | Default | Purpose |
|---|---|---|
| `ASIVM_ADMIN_USER`, `ASIVM_ADMIN_PASSWORD` | `admin`, generated | Initial administrator; applies only when no users exist |
| `ASIVM_SECRET_KEY` | generated, saved in the data directory | Session signing and integration-secret encryption; use 32+ random characters |
| `ASIVM_DATABASE_URL`, `ASIVM_DATA_DIR` | SQLite in `./data` | Database and storage location |
| `ASIVM_PORT` | `8000` | Published port (Docker) |
| `ASIVM_ALLOW_TCP_DISCOVERY` | `true` | Enable TCP-connect discovery |
| `ASIVM_TCP_ALLOWED_CIDRS` | loopback and private ranges | Authorized target ranges for discovery |
| `ASIVM_WORKER`, `ASIVM_SCHEDULER` | `true` | Durable background work and scheduled collection |
| `ASIVM_ASSESSMENT_AGE_HOURS` | `168` | How recent a successful scoped assessment must be |
| `ASIVM_RAW_RETENTION_DAYS` | `30` | Age at which raw payloads are archived |
| `ASIVM_INACTIVE_AFTER_HOURS` | `48` | Unseen assets become inactive after this long |
| `ASIVM_ANOMALY_THRESHOLD` | derived from the model | Override the anomaly decision threshold |
| `ASIVM_KEV_AUTO_SYNC` | `false` | Daily CISA KEV synchronization; needs internet |
| `ASIVM_EPSS_AUTO_SYNC` | `false` | Daily FIRST EPSS feed synchronization; needs internet |
| `ANTHROPIC_API_KEY`, `ASIVM_ASSISTANT_MODEL` | unset | Optional LLM assistant mode; evidence mode works without a key |
| `ASIVM_RATE_LIMIT_PER_MIN`, `ASIVM_LOGIN_RATE_LIMIT_PER_MIN` | `600`, `10` | Request limits |
| `ASIVM_TOKEN_TTL_MINUTES` | `480` | Session lifetime |
| `ASIVM_LOG_LEVEL`, `ASIVM_HOST` | `INFO`, `0.0.0.0` | Logging and bind address when run as a module |

The `ASIVM_` prefix and the `asivm` database name are compatibility identifiers from the project's earlier code name. An invalid numeric value stops start-up with a message naming the variable.

## Deployment notes

- Put the application behind a reverse proxy that terminates TLS. There is no built-in TLS, SSO or MFA.
- Use PostgreSQL (the bundled `docker-compose.yml`) for anything beyond a demonstration. Change `POSTGRES_PASSWORD`.
- Run one application replica.
- Back up with `scripts/backup.py` (backup, check, restore). The backup is **unencrypted JSON** that contains password hashes and the secret key, so store it accordingly. Restore needs a separate empty database.
- `GET /api/health` is the readiness check. `/api/metrics` returns Prometheus text for signed-in users. Administrators can monitor jobs and webhook deliveries in **Administration**; use the API commands below for automation.

### Administrator API commands

Sign in through `/api/auth/login` to obtain an administrator Bearer token. Set it in your shell without putting the token or password directly into a command's history:

```bash
export DEEPSIGHT_URL="http://localhost:8000"
read -rsp "Administrator Bearer token: " TOKEN
printf '\n'
export TOKEN
```

Inspect the runtime settings and recent background jobs:

```bash
curl -fsS "$DEEPSIGHT_URL/api/system/settings" -H "Authorization: Bearer $TOKEN"
curl -fsS "$DEEPSIGHT_URL/api/jobs" -H "Authorization: Bearer $TOKEN"
curl -fsS -X PUT "$DEEPSIGHT_URL/api/settings/assessment-age" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data '{"hours":168}'
```

Pause or resume the scheduler. Pausing prevents new automatic work from being enqueued; it does not cancel queued jobs or stop the worker. The deployment must have `ASIVM_SCHEDULER=true` for this control to be available.

```bash
curl -fsS -X PUT "$DEEPSIGHT_URL/api/system/scheduler" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data '{"paused":true}'
curl -fsS -X PUT "$DEEPSIGHT_URL/api/system/scheduler" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data '{"paused":false}'
```

Retry a failed job or webhook delivery by its ID. These operations can repeat collection or send an event to an external destination; only retry work you intend to run again.

```bash
curl -fsS -X POST "$DEEPSIGHT_URL/api/jobs/123/retry" \
  -H "Authorization: Bearer $TOKEN"
curl -fsS "$DEEPSIGHT_URL/api/webhooks/deliveries" \
  -H "Authorization: Bearer $TOKEN"
curl -fsS -X POST "$DEEPSIGHT_URL/api/webhooks/dispatch" \
  -H "Authorization: Bearer $TOKEN"
curl -fsS -X POST "$DEEPSIGHT_URL/api/webhooks/deliveries/123/retry" \
  -H "Authorization: Bearer $TOKEN"
unset TOKEN
```

## Checks

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests -q
node --check app/static/app.js
python3 -m compileall -q app lab scripts
ruff check app lab scripts tests
```

Tests use a disposable database. Optional PostgreSQL tests need `ASIVM_TEST_DATABASE_URL` pointing at a **new, empty** database. CI runs the same checks plus a Docker build and a dependency audit (see [docs/QA.md](docs/QA.md) for the open advisory).

## Project layout

```
app/            FastAPI application: api, pipeline, engines/ (identity, state, intel, iot, anomaly, risk, graph, ml),
                connectors/, assistant, remediation, reports, static/ (web interface)
lab/ scripts/   isolated IoT lab, launcher, backup, evaluation and load tooling
eval/ samples/  fixed evaluation fixtures; sample imports and the practice scenario
tests/ qa/      automated tests; saved QA logs
docs/           manual, walkthrough, architecture, status, QA
```
