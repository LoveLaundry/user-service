-- Postgres migration (user-service / pilot)
-- Phase 3a: per-dialect migrations. Composite indexes start with tenant_id.
-- RLS is defense-in-depth (database_per_tenant is primary isolation).

BEGIN;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, -- ULID (app-generated). Legacy numeric ids may exist during migration.
    laundry_id TEXT NOT NULL, -- tenant == laundry
    user_name TEXT NOT NULL,
    bio_data TEXT NULL,
    user_dp TEXT NULL,
    mobile_number TEXT NULL,
    email TEXT NULL,
    role_id TEXT NOT NULL,
    employee_id TEXT NULL,
    auth_id TEXT NOT NULL,
    password TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unset',
    permissions TEXT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

-- Unique constraints scoped per tenant
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_tenant_auth_id ON users (laundry_id, auth_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_tenant_email ON users (laundry_id, email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_tenant_employee_id ON users (laundry_id, employee_id) WHERE employee_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_users_tenant_created_at ON users (laundry_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_users_tenant_status ON users (laundry_id, status);

-- Row Level Security (defense in depth). App sets: SET LOCAL app.tenant_id = '<laundry_id>';
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_users ON users;
CREATE POLICY tenant_isolation_users ON users
    USING (laundry_id = current_setting('app.tenant_id', true))
    WITH CHECK (laundry_id = current_setting('app.tenant_id', true));

COMMIT;
