# ActChain — Step 1 (Week 1 Kickoff)

Multi-tenant, Java 25 + Spring Boot 4.1.2 runtime authorization and cryptographic provenance platform paired with **ThunderID 1.0**.

## Quickstart (Step 1 Verification)

### 1. Boot Local Infrastructure (ThunderID 1.0, PostgreSQL 18.7, Redis, MinIO)
```bash
cd deploy
docker compose up -d
docker compose ps
```
- **ThunderID Console:** `https://localhost:8090/console`
- **MinIO Console:** `http://localhost:9001` (bucket `actchain-audit` is auto-created)
- **PostgreSQL 18.7:** `localhost:5432/actchain` (`actchain_migrator` for Flyway DDL, `actchain_app` non-superuser for runtime RLS)

### 2. Run `actchain-common` Unit Tests (Java 25 LTS)
```bash
mvn -pl actchain-common test
```
Verifies:
- `AuthorizationScopeTest`: monotone narrowing (`meet()`), strict attenuation rejecting scope widening, budget inflation, and prohibited-sequence (`X`) removal.
- `ProvenanceTagTest`: lattice trust lowering, CaMeL `readers` intersection, provenance laundering prevention through intermediate tools, and PACT L3 role-scoped `DischargeCertificate` enforcement.
- `ThunderIdTokenParserTest`: local JWKS signature verification, nested RFC 8693 `act` chain extraction, and expired/rogue-key rejection.

### 3. Verify PostgreSQL 18 `uuidv7()` & RLS Fail-Closed Isolation
Once Flyway migrations (`V1` + `V2`) have run against `actchain`, test directly via `psql`:
```sql
-- Connected as non-superuser actchain_app:
SET ROLE actchain_app;

-- Without app.current_tenant set, SELECT returns 0 rows and INSERT fails closed:
SELECT count(*) FROM relation_tuples;

-- Scoped inside a transaction:
BEGIN;
SET LOCAL app.current_tenant = 'tenant-acme';
INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id)
VALUES ('tenant-acme', 'document', 'q3_payroll', 'viewer', 'user', 'alice');
SELECT id, tenant_id FROM relation_tuples;
COMMIT;
```
