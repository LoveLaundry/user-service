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
