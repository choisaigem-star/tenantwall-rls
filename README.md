# TenantWall RLS — Postgres & Supabase Multi-Tenant Isolation Auditor & SQL Patch Generator

**100% client-side, zero-dependency multi-tenant Postgres / Supabase Row-Level Security (RLS) auditor, Expand-and-Contract hardening SQL patch generator, CI cross-tenant penetration test generator, and SHA-256 SOC 2 trust evidence chain.**

Built for scaling B2B SaaS teams and rapidly shipped ("vibe-coded") apps preparing for enterprise security questionnaires and SOC 2 audits.

## What It Catches & Auto-Patches (10 Rules)
1. **`RLS-001` (CRITICAL)**: Multi-tenant tables with RLS disabled (`relrowsecurity = false`).
2. **`RLS-002` (HIGH)**: Missing `FORCE ROW LEVEL SECURITY` (table-owner bypass risk).
3. **`RLS-003` (CRITICAL)**: Permissive `USING (true)` / `WITH CHECK (true)` policies.
4. **`RLS-004` (CRITICAL)**: Policies missing `WITH CHECK` write guards (cross-tenant INSERT/UPDATE spoofing).
5. **`RLS-005` (HIGH)**: Nullable `tenant_id` / `organization_id` columns.
6. **`RLS-006` (HIGH)**: Missing leading B-Tree index on tenant isolation columns (RLS full-scan DoS).
7. **`RLS-007` (CRITICAL)**: Exposed `SUPABASE_SERVICE_ROLE_KEY` or hardcoded JWT secrets in API code.
8. **`RLS-008` (CRITICAL)**: IDOR — API handlers trusting client-supplied `req.body.tenant_id` / `req.query.tenant_id`.
9. **`RLS-009` (HIGH)**: `SECURITY DEFINER` functions missing `SET search_path = public, pg_temp`.
10. **`RLS-010` (MEDIUM)**: Tenant tables without explicit `CREATE POLICY` rules.

## Quick Start
- **Live Browser Demo (Zero SQL Leaves Browser)**: Open `index.html` or visit GitHub Pages.
- **Run Automated Unit Tests (Node 18+)**:
  ```bash
  npm test
  ```
- **Self-Host with Docker**:
  ```bash
  docker build -t tenantwall-rls .
  docker run -p 8080:80 tenantwall-rls
  ```

## License
MIT
