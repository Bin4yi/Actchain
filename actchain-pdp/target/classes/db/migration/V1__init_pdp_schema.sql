-- =============================================================================
-- V1: ActChain PDP Core Multi-Tenant Schema (PostgreSQL 18.7)
-- Uses native uuidv7() time-ordered primary keys to prevent B-tree write amplification.
-- =============================================================================

CREATE TABLE intent_sessions (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       TEXT NOT NULL,
    txn_id          UUID NOT NULL DEFAULT uuidv7(),
    initiating_sub  TEXT NOT NULL,
    tctx_json       JSONB NOT NULL,
    root_scope_json JSONB NOT NULL,
    max_tool_calls  INTEGER NOT NULL CHECK (max_tool_calls >= 0),
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, txn_id)
);

CREATE INDEX idx_intent_sessions_tenant_txn ON intent_sessions (tenant_id, txn_id);

CREATE TABLE relation_tuples (
    id               UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id        TEXT NOT NULL,
    object_type      TEXT NOT NULL,
    object_id        TEXT NOT NULL,
    relation         TEXT NOT NULL,
    subject_type     TEXT NOT NULL,
    subject_id       TEXT NOT NULL,
    subject_relation TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_relation_tuples_canonical
    ON relation_tuples (
        tenant_id, object_type, object_id, relation,
        subject_type, subject_id, COALESCE(subject_relation, '')
    );

CREATE INDEX idx_relation_tuples_lookup
    ON relation_tuples (tenant_id, object_type, object_id, relation);

CREATE TABLE tool_contracts (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    pact_level      TEXT NOT NULL CHECK (pact_level IN ('L0', 'L1', 'L2', 'L3')),
    contract_json   JSONB NOT NULL,
    version         BIGINT NOT NULL DEFAULT 1,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, tool_name)
);

CREATE TABLE tenant_policy_versions (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       TEXT NOT NULL UNIQUE,
    policy_version  BIGINT NOT NULL DEFAULT 1,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE revoked_transactions (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       TEXT NOT NULL,
    txn_id          UUID NOT NULL,
    reason          TEXT NOT NULL,
    revoked_by      TEXT NOT NULL,
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, txn_id)
);

CREATE TABLE revoked_identities (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       TEXT NOT NULL,
    principal_id    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    revoked_by      TEXT NOT NULL,
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, principal_id)
);

CREATE TABLE sealed_tool_secrets (
    id                UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id         TEXT NOT NULL,
    tool_name         TEXT NOT NULL,
    ciphertext_b64    TEXT NOT NULL,
    key_version       TEXT NOT NULL,
    rotated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, tool_name)
);

-- Grant least-privilege DML access to the non-superuser runtime role
GRANT SELECT, INSERT, UPDATE, DELETE ON
    intent_sessions,
    relation_tuples,
    tool_contracts,
    tenant_policy_versions,
    revoked_transactions,
    revoked_identities,
    sealed_tool_secrets
TO actchain_app;
