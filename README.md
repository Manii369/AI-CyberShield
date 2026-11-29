# AI CyberShield — Phases 1–4G

A defensive Flask application for local web request monitoring, safe rejection of simulated SQL injection and XSS, and an additional locally trained text classifier. Phase 3 adds periodic dashboard updates from an authenticated read-only endpoint and a bundled-sample comparison of deterministic rules against actual local model output. Phase 4A adds SQLite-backed workspaces, memberships, roles, audience preferences, and tenant-scoped dashboard data. Phase 4B normalizes internal security events, versions the deterministic rules, and groups SQLi/XSS detections into workspace-scoped findings with an evidence history. Phases 4D.1–4D.3 add secure external event ingestion, workspace-scoped integrations, connection verification, Python and Node SDKs, and FastAPI, Express, and Next.js examples. All frameworks reuse the same bounded ingestion API. The classifier remains informational; deterministic rules and application security controls remain responsible for request rejection.

## Included

- Dashboard with request totals, suspicious and rejected counts, risk distribution, timestamps, explanations, rule protection status, and local model availability.
- Dashboard data refreshes every 15 seconds from authenticated `GET /api/dashboard-data`. Polling requests are excluded from ordinary event logging so they do not inflate their own metrics; rejected rate-limited polling is still recorded as a security event.
- Test Lab comparison table displays separate rule-detector outcomes and locally generated model categories/probabilities for the bundled allowlisted samples.
- Fictional SQLite demo site with login and safe search.
- Workspaces with Owner, Admin, Member, and Viewer roles; users can belong to multiple workspaces. Small Business/Developer audience preference is stored separately for each membership.
- Phase 4F adds controlled first-owner provisioning, invitation-only account creation, expiring single-use invitation and password-reset links, session invalidation after password reset, membership role changes/removal, and workspace audit history.
- Dashboard security-event totals and activity are scoped to the currently selected workspace. Viewer memberships are read-only; Members can use Search and the Test Lab, and workspace membership management is limited to Owners/Admins.
- Internal events are validated, size-bounded, provenance-tagged, and redacted before storage. Rule detections record the deterministic rule version and create deduplicated findings that retain links to all original event evidence.
- Findings are workspace-scoped and can be acknowledged, resolved, or reopened by users with write permission. Status changes have a separate history; the original event evidence is not overwritten.
- Workspace Owners/Admins can create and revoke Python SDK, FastAPI, Node.js/Express, and Next.js integrations. Credentials expire within 1–365 days, store only a SHA-256 token hash, and are shown once at creation. Integration status and event history are workspace-scoped.
- `POST /api/v1/ingest/events` accepts bounded, schema-validated event summaries through a workspace-scoped bearer token. It applies idempotency, rate limits, redaction, and the same event/finding persistence path as internal events.
- Dependency-free Python and Node.js SDKs are under `sdk/` and `sdk-node/`. Framework examples are under `integrations/`; the customer Flask demo remains separate under `demo_app/` with its own SQLite database.
- Password hashing, CSRF protection, parameterized SQL, server-side validation, Jinja output escaping, and browser security headers.
- Phase 4G adds Gunicorn/systemd/Nginx deployment examples, trusted-proxy source filtering, structured redacted logs, liveness/readiness checks, configurable SQLite lock waits, and validated non-overwriting SQLite backup/restore commands.
- Deterministic SQLi/XSS signatures, request rate limiting, temporary blocking after repeated failed sign-ins, and sanitized SQLite event logging.
- A local scikit-learn TF-IDF character n-gram + logistic regression classifier, a synthetic dataset, reproducible holdout evaluation, and a Test Lab model demonstration.

Ordinary request events store method, matched application route (or a generic unmatched marker), parameter count, and response status. Test Lab submissions store only their bundled sample ID and the advisory predicted category. Submitted request values or field names, passwords, CSRF tokens, cookies, and session secrets are not stored. The request's raw path, query string, and client-supplied headers are not written to the event log.

## macOS setup

Use Python 3.10 or newer. From the project directory, explicitly enable fictional demo accounts only for local demo use:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
export CYBERSHIELD_DEMO_MODE=true
flask --app app init-db
```

`scikit-learn` and its numerical dependencies are installed locally; the local classifier requires no hosted ML API or API key. The optional event-ingestion integration uses a workspace API credential. The database is created under `instance/cybershield.sqlite3`. `flask --app app init-db` applies numbered SQLite migrations through version 7 and does not reset existing records. Demo accounts are seeded only when `CYBERSHIELD_DEMO_MODE=true` is explicitly set. Back up an existing database before its first migration. Existing unversioned data is retained, legacy events are assigned to a `Demo Workspace`, and existing users receive memberships there.

## Workspaces and access

After signing in, use **Workspaces** to create or switch workspaces, set your audience preference, add an existing local account by username, send a one-time email invitation, change permitted roles, or remove a member. Owners and Admins can create/revoke credentials; workspace members with read access can view integration status and its event history. There is no public registration: new accounts require a workspace invitation. Owners/Admins can grant only the roles shown for their own role; an Owner cannot be demoted or removed. Sensitive membership and integration actions are recorded in workspace activity history. A newly created workspace makes its creator the Owner.

Invitations expire after 48 hours and can be used once. Password-reset links expire after one hour and can be used once. Both token types are stored only as SHA-256 hashes. Tokens are placed in URL fragments, not request paths or query strings, and removed from browser history before form submission. Password resets increment the account's session version, invalidating prior sessions. Passwords must be at least 12 characters and use at least three character types. Reset requests return the same response whether or not an account exists.

Set `CYBERSHIELD_EMAIL_PROVIDER=smtp` and configure SMTP for email delivery. In explicit demo mode, the default provider writes `.eml` files with owner-only permissions to `instance/development-mail`; inspect these files locally to test invitation and reset flows. This development outbox is disabled outside demo mode. Legacy accounts without an email address cannot use self-service reset until an operator verifies the account holder and assigns an address with `flask --app app set-account-email USERNAME`; that command invalidates existing sessions. Existing accounts and memberships are preserved during migration.

Owners can add Admins, Members, and Viewers. Admins can add Members and Viewers. Members can read and use the local Search and Test Lab flows. Viewers can view workspace dashboard, Search, and Test Lab pages, but cannot submit searches or run classifications. Audience preference (`Small Business` or `Developer`) does not grant permissions and may differ between a user's workspaces.

Workspace data isolation is not a claim that the application protects external websites or networks. External event ingestion accepts reports only; it does not scan customer applications or provide real-time protection.

## Events and findings

The Flask request guard reuses the existing SQL injection and XSS signatures. Matching events are stored with source provenance and rule version `web-rules-v1`; repeated matches with the same workspace, finding type, rule version, route, and explanation are grouped into one finding while each event remains linked as evidence. Event metadata is bounded and redacts common credential, cookie, token, identity, and workspace fields. Unauthenticated events can remain unassigned; workspace attribution is only written after membership validation.

Open **Findings** from the authenticated navigation to review the active workspace's findings. Members, Admins, and Owners can update statuses; Viewers can only read. Status changes follow `Open → Acknowledged/Resolved`, `Acknowledged → Open/Resolved`, and `Resolved → Open`. The local Test Lab records only allowlisted sample IDs and advisory predictions; ML predictions do not create findings or determine enforcement.

### External event ingestion

An Owner/Admin can create a framework-specific integration from **Workspaces**.
The bearer token is shown once, grants only `events:write` in that workspace,
and may be revoked there. Developers can select an integration type and follow
the setup example on its management page. Small Business users see connection
status and recent customer-reported activity. To verify a connection, submit
an `integration_test` event through any SDK; it is marked as a test and does
not create a finding. Every client uses the same endpoint and event contract:

```http
POST /api/v1/ingest/events
Authorization: Bearer <workspace-token>
Content-Type: application/json
Idempotency-Key: checkout-alert-0001
```

```json
{
  "event_type": "request_anomaly",
  "risk_level": "medium",
  "action_taken": "rejected",
  "metadata": {
    "method": "POST",
    "route": "checkout",
    "status": 403,
    "parameter_count": 1
  }
}
```

The event body is limited to 8 KiB. Only the documented schema and safe
metadata fields are accepted; request bodies, passwords, cookies, session
tokens, workspace identifiers, full URLs, and unknown fields are not accepted.
Use a unique 8–128 character `Idempotency-Key` for a new event and reuse that
key only for retries of the same event. Repeated matching submissions return
the original event ID; a conflicting payload returns `409`. Invalid/expired/
revoked credentials return `401`, invalid event data `400`, excessive payloads
`413`, and throttled credentials `429`. The process-local ingestion limiter
defaults to 60 requests per credential per 60 seconds.

Install the Python SDK with `python -m pip install ./sdk` or the Node SDK with
`npm install ./sdk-node`. The framework examples and local instructions are:

- FastAPI `>=0.110,<1`, Python 3.10+, Uvicorn `>=0.29,<1`:
  [integrations/fastapi/README.md](./integrations/fastapi/README.md)
- Express `>=5.1,<6`, Node.js 20+:
  [integrations/express/README.md](./integrations/express/README.md)
- Next.js `15.x` App Router, Node.js 20.9+:
  [integrations/nextjs/README.md](./integrations/nextjs/README.md)
- Python SDK event contract and behavior:
  [sdk/README.md](./sdk/README.md)
- Node SDK event contract and behavior:
  [sdk-node/README.md](./sdk-node/README.md)

The Node SDK has no runtime dependencies and uses Node's built-in `fetch`.
The npm package is local to this repository and is not published to a registry.
Configure `CYBERSHIELD_API_URL` and `CYBERSHIELD_API_TOKEN` only on the server.
The framework demos bind to loopback and protect their test route with a
separate trigger secret; use your application's own authorization before
exposing event submission routes.

The separate customer Flask demo is started with `python demo_app/app.py`. It
listens on `127.0.0.1:5001` and stores sample report history at
`demo_app/instance/customer_demo.sqlite3`, not in the platform database.

## Build the homepage assets

The public homepage uses locally bundled Three.js, GSAP, and Manrope assets. Install Node.js 20.19+ (or 22.12+) and build the same-origin static bundle:

```bash
npm ci
npm run build
```

The build writes the homepage entry, lazy-loaded 3D dependencies, and font assets under `static/homepage/`. The scene starts only near the hero, has a CSS fallback, and stays static when reduced motion is enabled. Flask's existing content security policy remains same-origin only.

## Train and evaluate the local model

Run these commands from the project root with the virtual environment active:

```bash
python -m security.ml_classifier evaluate
python -m security.ml_classifier train
```

Both commands train/evaluate on a deterministic stratified 75%/25% split (`random_state=42`) and print the metrics produced by that run, including accuracy, macro-F1, class precision/recall/F1, and test support. The `evaluate` command does not save a model. The `train` command then fits the model on the full dataset and saves the local artifact to `instance/cybershield-model.joblib`. The Flask app checks this path on startup; restart the app after training to load it. The database is not changed by model training.

You may override the local artifact path using `CYBERSHIELD_MODEL_PATH`. Do not load model artifacts from untrusted sources: scikit-learn's joblib serialization is intended for locally generated trusted artifacts.

## Synthetic training data and evaluation limits

`data/synthetic_web_requests.csv` contains 60 fictional text examples, balanced across `benign`, `sqli_like`, and `xss_like`. It is a small illustrative teaching dataset, not real traffic, not user data, and not sufficient to train a production security classifier. The held-out score measures only this tiny synthetic split; it is not a measure of real-world effectiveness. Similar synthetic samples can also make the result optimistic. Features are fit as part of a scikit-learn pipeline on only the training split before test-set evaluation, avoiding vectorizer leakage.

The reported logistic-regression probabilities are genuine model outputs, but they are not calibrated security confidence. The application does not use them to authorize, reject, or block requests.

## Start the local application

```bash
source .venv/bin/activate
npm run build
python app.py
```

Open <http://127.0.0.1:5000>. The default bind address is `127.0.0.1`; keep the demonstration local and do not expose the development server to a network.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CYBERSHIELD_HOST` | `127.0.0.1` | Bind address; keep it local for the lab |
| `CYBERSHIELD_PORT` | `5000` | HTTP port |
| `CYBERSHIELD_DATABASE` | `instance/cybershield.sqlite3` | SQLite database path |
| `CYBERSHIELD_MODEL_PATH` | `instance/cybershield-model.joblib` | Local trained classifier artifact |
| `CYBERSHIELD_SECRET_KEY` | Random per process | Flask session signing key; set a stable private value if needed |
| `CYBERSHIELD_DEMO_MODE` | `false` | Set to `true` only for local fictional demo accounts and development email |
| `CYBERSHIELD_EMAIL_PROVIDER` | `none` (`development_file` in demo mode) | `smtp`, `development_file` (demo mode only), or `none` |
| `CYBERSHIELD_EMAIL_FROM` | unset | Sender address for SMTP messages |
| `CYBERSHIELD_SMTP_HOST` | unset | SMTP hostname |
| `CYBERSHIELD_SMTP_PORT` | `587` | SMTP port |
| `CYBERSHIELD_SMTP_USERNAME` | unset | Optional SMTP login name |
| `CYBERSHIELD_SMTP_PASSWORD` | unset | Optional SMTP password; keep it in a secret manager |
| `CYBERSHIELD_SMTP_USE_TLS` | `true` | Require STARTTLS for SMTP; production requires this |
| `CYBERSHIELD_PUBLIC_BASE_URL` | unset | Absolute HTTPS base URL used in production account emails |
| `CYBERSHIELD_EMAIL_OUTBOX_DIR` | `instance/development-mail` | Private local outbox path used only in demo mode |
| `CYBERSHIELD_PASSWORD_RESET_RATE_LIMIT` | `5` | Reset attempts per client/email during the reset window |
| `CYBERSHIELD_PASSWORD_RESET_RATE_WINDOW` | `300` | Password-reset limiter window in seconds |
| `CYBERSHIELD_RATE_LIMIT` | `120` | Requests allowed per client in the rate window |
| `CYBERSHIELD_RATE_WINDOW` | `60` | Rate-limit window in seconds |
| `CYBERSHIELD_INGEST_RATE_LIMIT` | `60` | Events allowed per API credential in the ingestion window |
| `CYBERSHIELD_INGEST_RATE_WINDOW` | `60` | Ingestion rate-limit window in seconds |
| `CYBERSHIELD_FAILED_LOGIN_LIMIT` | `5` | Failed logins from a client before temporary blocking |
| `CYBERSHIELD_FAILED_LOGIN_WINDOW` | `300` | Failed-login counter window in seconds |
| `CYBERSHIELD_RATE_LIMIT_BACKEND` | `memory` | `memory` for local single-process use or `redis` for shared limits |
| `CYBERSHIELD_REDIS_URL` | unset | Redis URL required when the shared backend is selected |
| `CYBERSHIELD_REDIS_KEY_PREFIX` | `ai-cybershield` | Namespace shared rate-limit keys per deployment |
| `CYBERSHIELD_REDIS_SOCKET_TIMEOUT` | `1.0` | Redis connection and command timeout in seconds |
| `CYBERSHIELD_ENV` | `development` | Set to `production` to enable strict startup checks |
| `CYBERSHIELD_COOKIE_SECURE` | `false` | Set to `true` when the browser connects over HTTPS |
| `CYBERSHIELD_TRUSTED_HOSTS` | unset | Comma-separated accepted hostnames; required in production |
| `CYBERSHIELD_TRUSTED_PROXY_HOPS` | `0` | Exact trusted proxy count for forwarded client IP and HTTPS headers |
| `CYBERSHIELD_TRUSTED_PROXY_CIDRS` | unset | Comma-separated proxy source CIDRs; required when trusted hops are enabled |
| `CYBERSHIELD_LOG_LEVEL` | `INFO` | Application log level; production accepts `INFO`, `WARNING`, or `ERROR` |
| `CYBERSHIELD_SQLITE_BUSY_TIMEOUT_SECONDS` | `5` | SQLite lock wait timeout; must be positive |
| `GUNICORN_WORKERS` | `2` | Synchronous Gunicorn worker count |
| `GUNICORN_TIMEOUT_SECONDS` | `30` | Gunicorn request timeout |
| `GUNICORN_GRACEFUL_TIMEOUT_SECONDS` | `30` | Time allowed for workers to shut down gracefully |

Without `CYBERSHIELD_SECRET_KEY`, a new random signing key is generated at startup, so browser sessions end when the process restarts. Set a private random value for a persistent local session key; never commit a real secret.

## Production deployment requirements

### Deployment prerequisites

Before provisioning a host, confirm the operator has:

- A supported Linux host with Python 3.10 or newer, persistent local storage,
  and a dedicated unprivileged `cybershield` service account.
- Nginx and a valid TLS certificate for the production hostname. Do not expose
  the application server directly to the public network.
- A reachable Redis service. Use TLS for remote Redis; production permits
  non-TLS Redis only when it is bound to loopback.
- A TLS-capable SMTP provider, verified sender address, and public HTTPS URL
  for invitation and password-reset links.
- A private environment file or secret manager, encrypted off-host backups,
  and an operator responsible for restore drills and monitoring.

Install the production server and Redis client in the deployment virtual
environment. Create the persistent data directory with ownership and
permissions limited to the service account and authorized operators. Ensure
the parent directory of `CYBERSHIELD_DATABASE` exists before initialization;
the application does not create arbitrary database parent directories. Keep
SQLite on local persistent storage, not a shared network filesystem.

The local defaults are not production settings. When `CYBERSHIELD_ENV=production`,
startup refuses to continue unless an explicit 32-character-or-longer
`CYBERSHIELD_SECRET_KEY`, disabled debug mode, secure session cookies, trusted
hosts, a configured Redis rate-limit backend, TLS-enabled SMTP, and a public
HTTPS base URL are present. The Redis-backed sliding-window limiter shares
request, ingestion, failed-login, and password-reset state between workers.
Redis must be reachable at startup; runtime Redis errors return 503
rather than allowing requests through without a limit.

Install the production WSGI server on a supported Linux deployment host:

```bash
python -m pip install -r requirements-production.txt
python -m pip install -r requirements-rate-limit-redis.txt
export CYBERSHIELD_ENV=production
export CYBERSHIELD_SECRET_KEY='<private random value of at least 32 characters>'
export CYBERSHIELD_INSTANCE_DIR=/var/lib/ai-cybershield
export CYBERSHIELD_DATABASE=/var/lib/ai-cybershield/cybershield.sqlite3
export CYBERSHIELD_DEBUG=false
export CYBERSHIELD_COOKIE_SECURE=true
export CYBERSHIELD_TRUSTED_HOSTS='shield.example.com'
export CYBERSHIELD_TRUSTED_PROXY_HOPS=1
export CYBERSHIELD_TRUSTED_PROXY_CIDRS='127.0.0.1/32'
export CYBERSHIELD_SQLITE_BUSY_TIMEOUT_SECONDS=5
export CYBERSHIELD_RATE_LIMIT_BACKEND=redis
export CYBERSHIELD_REDIS_URL='rediss://<user>:<password>@redis.example.com:6379/0'
export CYBERSHIELD_REDIS_KEY_PREFIX='cybershield-production'
export CYBERSHIELD_DEMO_MODE=false
export CYBERSHIELD_EMAIL_PROVIDER=smtp
export CYBERSHIELD_EMAIL_FROM='security@example.com'
export CYBERSHIELD_SMTP_HOST='smtp.example.com'
export CYBERSHIELD_SMTP_PORT=587
export CYBERSHIELD_SMTP_USE_TLS=true
export CYBERSHIELD_PUBLIC_BASE_URL='https://shield.example.com'
```

For this deployment, explicitly set `CYBERSHIELD_ENV`,
`CYBERSHIELD_SECRET_KEY`, `CYBERSHIELD_DEBUG`,
`CYBERSHIELD_DEMO_MODE=false`, `CYBERSHIELD_COOKIE_SECURE`,
`CYBERSHIELD_TRUSTED_HOSTS`, `CYBERSHIELD_RATE_LIMIT_BACKEND=redis`,
`CYBERSHIELD_REDIS_URL`, `CYBERSHIELD_EMAIL_PROVIDER=smtp`,
`CYBERSHIELD_EMAIL_FROM`, `CYBERSHIELD_SMTP_HOST`,
`CYBERSHIELD_SMTP_PORT`, `CYBERSHIELD_SMTP_USE_TLS=true`,
`CYBERSHIELD_PUBLIC_BASE_URL`, and `CYBERSHIELD_DATABASE`. Keep the signing
key, Redis URL, and any SMTP authentication values in the private environment
file or secret manager; do not put real values in shell history or source
control. `CYBERSHIELD_SMTP_USERNAME` and `CYBERSHIELD_SMTP_PASSWORD` are
needed only when the SMTP provider requires authentication. Set
`CYBERSHIELD_TRUSTED_PROXY_HOPS` and `CYBERSHIELD_TRUSTED_PROXY_CIDRS` to the
actual proxy chain when TLS terminates before Flask. The example uses one
loopback Nginx proxy; replace it with the immediate peer address observed by
the application. `CYBERSHIELD_INSTANCE_DIR` does not replace setting an
explicit persistent `CYBERSHIELD_DATABASE` path.

If TLS terminates at a reverse proxy, set `CYBERSHIELD_TRUSTED_PROXY_HOPS` to
the exact number of trusted proxies and `CYBERSHIELD_TRUSTED_PROXY_CIDRS` to
the proxy source networks observed by the app. Forwarded headers are stripped
unless the immediate peer is in those CIDRs; default routes such as `0.0.0.0/0`
are rejected. `TRUSTED_HOSTS` rejects requests for other hostnames. The Flask
development server is disabled when the process is run directly in production.
Initialize or upgrade the database before serving traffic, and take a
consistent SQLite backup first. Run `backup-db` only when an initialized
database already exists; choose a protected backup directory and a destination
filename that does not already exist. On a fresh install, run `init-db` before
provisioning:

```bash
flask --app app backup-db /secure-backups/cybershield-before-upgrade.sqlite3
flask --app app init-db
flask --app app provision-owner
gunicorn --config gunicorn.conf.py app:app
```

`gunicorn.conf.py` binds to loopback by default, uses two synchronous workers,
bounded request/graceful-shutdown timeouts, disables access logs to avoid
recording query strings, and sends application errors to stderr. Install
`deploy/ai-cybershield.service` and `deploy/nginx-cybershield.conf` only after
reviewing their paths, account, host name and TLS certificate locations. The
systemd unit uses a dedicated unprivileged user, a private environment file and
a writable data directory. Configure Nginx to be the only public ingress and
set the proxy CIDR to its actual local source address.

For upgrades, create and verify a backup before running `init-db`; migrations
are versioned and idempotent, but have no automatic down-migrations. Keep
SQLite on persistent local storage with restrictive file permissions, monitor
free disk space and lock errors, and retain encrypted off-host backups. The
online `backup-db` command uses SQLite's backup API and refuses to overwrite an
existing destination. `restore-db BACKUP --destination NEW_PATH` validates
integrity and migration history, writes a new file only, and refuses to replace
anything. Stop the application before switching `CYBERSHIELD_DATABASE` to a
restored copy, then run `init-db` with the matching application version before
starting it. Keep the original file untouched until the restored instance has
been checked. A daily backup with 30 days of encrypted off-host retention is a
reasonable starting policy; periodically test restoring to a separate path and
verify application-level records. For a recovery:

1. Stop the service and choose a new, empty restore path on the persistent
   filesystem. Keep the original database untouched.
2. As the service account, with the same protected production environment
   loaded, run `flask --app app restore-db BACKUP_PATH --destination NEW_PATH`.
   The command validates SQLite integrity and migration history and refuses to
   replace an existing destination.
3. Point `CYBERSHIELD_DATABASE` at `NEW_PATH` in the protected environment
   configuration. Run `flask --app app init-db` using the matching application
   version before starting the service.
4. Start the service and verify `/health/ready`, sign-in, workspace data,
   findings, and tenant isolation. Keep the original database untouched until
   these application-level checks pass.

Never restore over the live database or use a destructive reset command.

SQLite remains the supported database. The application opens request-scoped
connections, enables foreign keys and has a configurable busy timeout, but
does not provide multi-host locking, HA, or zero-downtime database failover.
Do not run multiple app replicas against independent SQLite files. PostgreSQL
support and data migration are not implemented or tested; adopt them only as a
separate project with transaction/migration compatibility, import validation
and tenant-isolation regression tests.

### Hosting assessment

| Hosting option | Fit for current SQLite architecture |
| --- | --- |
| Single VPS | **Recommended.** A persistent local filesystem supports SQLite, Gunicorn, Nginx and Redis on one host. The operator owns patching, TLS, backups and recovery. |
| Render | Persistent disks survive deploys but attach to one service instance; Render documents that disk-backed services cannot scale to multiple instances and deployments have downtime. Daily snapshots are available, but are not a substitute for application-level database backups. |
| Railway | Volumes support persistent storage and manual/automated backups, but replicas cannot use volumes and deployments have a brief downtime window. A single replica is required for SQLite. |
| Fly.io | A volume is local to one machine and is not automatically replicated. A single-machine SQLite deployment accepts host-failure and deploy downtime; redundancy needs an explicit database replication design. |

Render, Railway and Fly.io can be considered for a single-instance deployment
only after validating current plan limits, persistent-volume behavior, backups,
health checks and recovery. For multiple app replicas, use a supported shared
database rather than copying SQLite files between instances. No provider has
been selected, contacted for provisioning, or deployed to.

Useful current vendor references:
[Render disks](https://render.com/docs/disks),
[Railway volumes](https://docs.railway.com/volumes/reference), and
[Fly.io volumes](https://docs.fly.io/volumes/overview.md).

`GET /health/live` reports that the process can respond.
`GET /health/ready` checks the current schema and, when Redis is configured,
Redis reachability; it returns only a generic readiness state. Logs are compact
JSON with request IDs and credential redaction. Gunicorn access logs are off
because default request-line logging can capture query strings. Secure log
retention/collection, alerting and an external error-reporting provider remain
deployment responsibilities; no third-party reporting integration is enabled.

Production initialization does not seed demo accounts. The `provision-owner`
command prompts for an email and password without accepting the password as a
command-line argument; it refuses to take over a database containing other
accounts and can run only once. If an existing database contains the original
unchanged seeded `demo`/`analyst` credentials, initialization disables those
accounts without deleting user or membership records, then permits first-owner
provisioning. Accounts whose demo passwords were changed are preserved and
require an operator-reviewed migration/provisioning plan; the command will
not take over such a database. Configure SMTP and the public HTTPS URL before
initializing/provisioning. Keep SMTP secrets private and never copy
development-outbox links into production.

## Demo credentials

| Username | Password |
| --- | --- |
| `demo` | `CyberShield-Demo-2026!` |
| `analyst` | `LocalLab-Analyst-2026!` |

These fictional accounts are created only when `CYBERSHIELD_DEMO_MODE=true` is explicitly set. Passwords are stored as Werkzeug hashes. They are disabled during non-demo initialization if their password still matches the shipped default. Never use these accounts in production.

## Demonstrate Phase 1 and Phase 2

1. Initialize the database, install dependencies, train the model, then start the server using the commands above.
2. Sign in with either demo account and view the Dashboard. Rule protection status and local model availability are shown separately.
3. The Dashboard updates its request counts, risk distribution, and recent events every 15 seconds. The authenticated refresh endpoint reads actual SQLite records and does not count successful polling as a new event. A visible status/error message indicates whether refreshes are current.
4. Open **Test Lab**. Review the **Rule versus ML comparison** table for all three bundled benign/SQLi-like/XSS-like samples. The page labels deterministic rule findings separately from predictions and probabilities actually returned by the loaded model. Use **Classify locally** to submit one allowlisted sample ID and see its detail result. If the model cannot load, its column reports unavailable rather than substituting a prediction.
5. Use **Demo website** to run normal searches. The SQL query is parameterized and output remains escaped.
6. Open **Demo website** and submit the clearly labeled SQLi/XSS demo inputs there to demonstrate deterministic rejection. These controls remain active whether the model is loaded, unavailable, or wrong.
7. To show authentication defenses, sign out and submit an incorrect password repeatedly; failures are logged without credential values and later attempts are temporarily blocked.

The synthetic strings are treated as data only. No payload is evaluated as SQL, JavaScript, shell commands, or code, and no request is sent to an external host. The app does not accept arbitrary text for ML testing; it classifies allowlisted samples from the bundled dataset.

## Run tests

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

Tests train and load a temporary local classifier, verify result structure and example categories, exercise unavailable/failing-model behavior, and cover authentication, CSRF, owner provisioning, registration invitations, password reset and session invalidation, workspace role changes/audit history, SQLi/XSS, rate limiting, safe queries, escaping, event normalization/redaction, rule regression samples, finding deduplication/status history, migrations, cross-workspace isolation, integration creation/status/history/revocation, test-event handling, ingestion validation/idempotency/limits, Python/Node SDK failures, the FastAPI example, and the separate demo database. Python tests use temporary SQLite/model/email files and in-process clients; they do not contact external hosts. Run Node SDK unit tests separately with `cd sdk-node && npm test`.

## Architecture

- `security/detection.py`: versioned deterministic SQLi/XSS signatures for incoming request values. These checks remain in the request pre-handler and reject matching inputs before route processing.
- `security/event_service.py`: validates and normalizes internal events, redacts metadata, verifies workspace membership, and transactionally links deterministic findings to immutable event evidence.
- `security/api_credentials.py` and `security/ingestion_service.py`: hash and authenticate workspace bearer tokens, validate the external event schema, enforce idempotency, redact before storage, and attribute event/finding records only to the credential's workspace.
- `POST /api/v1/ingest/events`: bounded bearer-authenticated event reporting. It does not accept a workspace identifier or raw request content.
- `sdk/cybershield_sdk/`: dependency-free customer client with request timeouts and safe error classes.
- `demo_app/`: separate sample customer Flask app and SQLite history, isolated from the platform database.
- `security/ml_classifier.py`: synthetic-data validation, train/test split, TF-IDF + logistic regression pipeline, evaluation, artifact save/load, and model predictions. The model is called only by the authenticated Test Lab for fixed sample IDs; it is not an enforcement control.
- `GET /api/dashboard-data`: authenticated, read-only JSON view over the existing SQLite event log. It returns actual counts, risk distribution, and recent events; polling is not written back as another event.
- `static/js/dashboard.js`: updates dashboard DOM nodes from the monitoring endpoint using text nodes/textContent, polls every 15 seconds, and shows an error message while preserving the last rendered snapshot if refresh fails.
- `security/rate_limiter.py` and `security/failed_logins.py`: existing local traffic/authentication policies.
- `data/synthetic_web_requests.csv`: fictional, labeled samples for training/evaluation and safe Test Lab demonstrations.

If the model artifact or dependency is unavailable, the app stays usable and labels the classifier unavailable. Model output never overrides deterministic rules, login checks, CSRF validation, rate limiting, or authorization. No model confidence is displayed when no model prediction was produced.

## Limitations

- This is an educational local lab and event-ingestion service, not a production WAF or complete authentication system.
- External event ingestion stores customer-reported summaries only; it is not external scanning, real-time monitoring, or protection for customer applications.
- Framework examples are starting points: the FastAPI sample is synchronous, the Next.js sample targets the App Router/Node runtime, and test routes must be adapted to each application's authentication before network exposure. The Node package is not yet published to npm.
- Synthetic data is small and deliberately simple; performance metrics do not generalize to real requests. Rule signatures may miss variants or flag benign input.
- The model's predicted probabilities are not calibrated or suitable for security decisions.
- Dashboard auto-refresh depends on an active authenticated browser session and the application process. On request failure, the interface keeps the last snapshot visible and signals that it may be stale.
- Local development uses in-memory rate and failed-login limits that reset on restart and do not coordinate across workers. Production startup requires the optional Redis backend; outages fail closed with 503 responses.
- HTTPS is not configured because the default deployment is loopback HTTP.
- Joblib model files are trusted local artifacts; loading an untrusted serialized model can be unsafe.
