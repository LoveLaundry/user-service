# user-service

FastAPI service for authentication, users, organisations (laundries, hotels,
shops), memberships, client accounts, platform-admin console and MFA. Supports
MongoDB and SQL (Postgres/SQLite) via `DB_TYPE`.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt   # tests
```

## Environment

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` / `MONGODB_MAIN_URI` | Primary database connection |
| `DB_TYPE` | `mongodb` (default), `postgresql` or `sqlite` |
| `MONGODB_DB_NAME`, `MONGODB_COLLECTION` | Mongo database/collection names |
| `MONGODB_MAIN_URI/DB`, `MONGODB_SECONDARY_*`, `MONGODB_LOCAL_*` | Multi-role topology |
| `JWT_SECRET` | Token signing secret (required) |
| `MASTER_KEY` | Field-level encryption KEK |
| `ALLOWED_ORIGINS` / `CORS_ORIGINS` | CORS allow-list (CSV) |
| `ENVIRONMENT` / `APP_ENV` | `production` default; dev envs enable dev CORS |
| `RATE_LIMIT_STORE` | `mongo` (default) or `memory` |
| `ALLOW_LEGACY_UNSTAMPED` | Allow unstamped documents; default off |
| `ADMIN_CONSOLE_ENABLED`, `ADMIN_ALLOWED_IPS` | Platform-admin console gate |
| `SYNC_ENABLED`, `SYNC_*` | Replication worker tuning |
| `SENTRY_DSN` | Optional error reporting |

## Run

```bash
uvicorn user_service.main:app --reload --port 8001
```

Login endpoints apply per-account + per-IP throttling with lockout
(`services/login_throttle.py`) and bcrypt runs in a threadpool.

## Test

```bash
pytest
```

Fully offline — Mongo collections are mocked in `tests/conftest.py`.

## Deploy

Vercel Python serverless (`api/index.py` when configured). Keep `JWT_SECRET`
and `MASTER_KEY` in the platform secret store; never commit them.

## Docker & VPS deployment

`Dockerfile`, `.dockerignore`, `docker-compose.yml` and `.env.example` are
provided. The container joins the shared `lovelaundry` Docker network as
`user-backend`, the hostname the front-end nginx configs proxy to.

```bash
cp .env.example .env   # set real values (JWT_SECRET, MASTER_KEY, DATABASE_URL, ...)
docker compose up -d --build
```

The service binds `127.0.0.1:${PORT:-8002}` → `8000`; front it with a host
reverse proxy for TLS. GitHub Actions deploys on push to `main`:

- **Vercel** — when `VERCEL_TOKEN`, `VERCEL_ORG_ID`, `VERCEL_PROJECT_ID`
  secrets are configured.
- **Any VPS** (Hostinger, AWS EC2, ...) — when `VPS_HOST`, `VPS_USER` and
  `VPS_SSH_KEY` secrets are set (`VPS_PORT` optional, default 22). The
  workflow rsyncs the repository to `VPS_DEPLOY_PATH` (variable, default
  `/opt/<repo>`) and runs `docker compose up -d --build --wait`. The server
  needs Docker Engine + the Compose plugin, and a `.env` file in the deploy
  directory — deploys never overwrite it.

---
BEYOND Software Creation by T.D Rasindu Dulshan Siriwardhana
