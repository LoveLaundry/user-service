-- MySQL migration (user-service / pilot)
-- Phase 3a: per-dialect migrations. Composite indexes start with tenant_id.
-- MySQL has no RLS: isolation is enforced in code + database_per_tenant routing.

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(26) PRIMARY KEY, -- ULID (app-generated)
    laundry_id VARCHAR(64) NOT NULL, -- tenant == laundry
    user_name VARCHAR(255) NOT NULL,
    bio_data TEXT NULL,
    user_dp TEXT NULL,
    mobile_number VARCHAR(64) NULL,
    email VARCHAR(255) NULL,
    role_id VARCHAR(64) NOT NULL,
    employee_id VARCHAR(64) NULL,
    auth_id VARCHAR(128) NOT NULL,
    password TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'unset',
    permissions TEXT NULL,
    version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL,
    UNIQUE KEY ux_users_tenant_auth_id (laundry_id, auth_id),
    UNIQUE KEY ux_users_tenant_email (laundry_id, email),
    UNIQUE KEY ux_users_tenant_employee_id (laundry_id, employee_id),
    INDEX ix_users_tenant_created_at (laundry_id, created_at),
    INDEX ix_users_tenant_status (laundry_id, status)
);
