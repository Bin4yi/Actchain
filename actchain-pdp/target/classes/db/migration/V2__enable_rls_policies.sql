-- =============================================================================
-- V2: Strict Multi-Tenant Row-Level Security (RLS) on All PDP Tables
--
-- Fail-closed guarantee:
--   NULLIF(current_setting('app.current_tenant', true), '') evaluates to NULL
--   when app.current_tenant is unset or empty. Because (tenant_id = NULL) is
--   UNKNOWN in SQL, PostgreSQL returns zero rows and rejects all writes unless
--   the Spring transaction wrapper explicitly executes:
--       SET LOCAL app.current_tenant = :tenantId;
-- =============================================================================

DO $$
DECLARE
    tbl TEXT;
    tables TEXT[] := ARRAY[
        'intent_sessions',
        'relation_tuples',
        'tool_contracts',
        'tenant_policy_versions',
        'revoked_transactions',
        'revoked_identities',
        'sealed_tool_secrets'
    ];
BEGIN
    FOREACH tbl IN ARRAY tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_policy ON %I '
            'USING (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), '''')) '
            'WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), ''''))',
            tbl
        );
    END LOOP;
END
$$;
