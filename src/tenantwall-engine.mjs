/**
 * TenantWall RLS — Postgres & Supabase Multi-Tenant RLS Isolation Auditor,
 * One-Click Hardening SQL Patch Generator, Cross-Tenant Pen-Test Generator
 * & SHA-256 SOC 2 Audit Chain.
 *
 * Zero external dependencies. Runs identically in Node.js (ESM) and modern browsers.
 *
 * Reused architectural patterns from NexusERP Cloud (E:\longrunB2B):
 *  - Declarative rule catalog & schema-upgrade transforms (migration-engine-skills/rules/)
 *  - Automated codemod patch generation + post-patch parity verification (migration-engine-skills/engine/src/)
 *  - Sequential SHA-256 hash-chained audit proof with GENESIS & verifyChain (backend/src/services/audit-service.ts)
 */

export const RLS_RULES = [
  { id: 'RLS-001', severity: 'CRITICAL', category: 'ISOLATION', weight: 18, title: 'Tenant Table Missing ENABLE ROW LEVEL SECURITY', remediation: 'Run ALTER TABLE <table> ENABLE ROW LEVEL SECURITY on every multi-tenant table.' },
  { id: 'RLS-002', severity: 'HIGH', category: 'ISOLATION', weight: 10, title: 'Table Missing FORCE ROW LEVEL SECURITY', remediation: 'Run ALTER TABLE <table> FORCE ROW LEVEL SECURITY so table owners cannot bypass RLS.' },
  { id: 'RLS-003', severity: 'CRITICAL', category: 'POLICY', weight: 16, title: 'Wide-Open USING (true) or WITH CHECK (true) Policy', remediation: 'Replace permissive USING (true) with strict tenant claim equality predicates.' },
  { id: 'RLS-004', severity: 'CRITICAL', category: 'POLICY', weight: 12, title: 'RLS Policy Missing WITH CHECK Write Guard', remediation: 'Add matching WITH CHECK (...) clause to prevent cross-tenant INSERT/UPDATE spoofing.' },
  { id: 'RLS-005', severity: 'HIGH', category: 'SCHEMA', weight: 10, title: 'Nullable tenant_id / org_id Column', remediation: 'Add NOT NULL constraint to tenant isolation columns after backfill.' },
  { id: 'RLS-006', severity: 'HIGH', category: 'PERFORMANCE', weight: 8, title: 'Missing B-Tree Index on Tenant Isolation Column', remediation: 'Add CREATE INDEX CONCURRENTLY on (tenant_id) to prevent RLS full-scan DoS.' },
  { id: 'RLS-007', severity: 'CRITICAL', category: 'API_SECURITY', weight: 10, title: 'Exposed service_role Key or Hardcoded DB Secret', remediation: 'Strip service_role secrets from code and use least-privilege role credentials.' },
  { id: 'RLS-008', severity: 'CRITICAL', category: 'API_SECURITY', weight: 8, title: 'IDOR: API Trusts Client-Supplied tenant_id / user_id', remediation: 'Derive tenant_id exclusively from verified JWT/session claims and SET LOCAL app.current_tenant_id.' },
  { id: 'RLS-009', severity: 'HIGH', category: 'PRIVILEGE', weight: 4, title: 'SECURITY DEFINER Function Missing search_path', remediation: 'Add SET search_path = public, pg_temp to every SECURITY DEFINER function.' },
  { id: 'RLS-010', severity: 'MEDIUM', category: 'ISOLATION', weight: 4, title: 'Multi-Tenant Table Missing Explicit Policy Definition', remediation: 'Define explicit CREATE POLICY ... FOR ALL with USING and WITH CHECK.' },
];

const TENANT_COL_NAMES = ['tenant_id', 'organization_id', 'org_id', 'workspace_id', 'account_id', 'user_id'];

function stripSqlComments(sql) {
  return String(sql ?? '')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\n]*/g, ' ');
}

function cleanIdent(name) {
  return String(name ?? '')
    .replace(/"/g, '')
    .replace(/^public\./i, '')
    .trim()
    .toLowerCase();
}

// ---------------------------------------------------------------------------
// 1. Postgres / Supabase SQL Schema & Policy Parser
// ---------------------------------------------------------------------------

export function parsePostgresSchema(rawSql) {
  const sql = stripSqlComments(rawSql);
  const tables = new Map();

  // Extract CREATE TABLE statements
  const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(([\s\S]*?)\)\s*;/gi;
  let m;
  while ((m = createTableRe.exec(sql)) !== null) {
    const tableName = cleanIdent(m[1]);
    const body = m[2];
    const colLines = body.split(/,(?![^(]*\))/).map((l) => l.trim()).filter(Boolean);

    let tenantCol = null;
    let tenantColNotNull = false;
    let tenantColType = 'uuid';

    for (const line of colLines) {
      if (/^(PRIMARY|FOREIGN|UNIQUE|CHECK|CONSTRAINT)\b/i.test(line)) continue;
      const parts = line.split(/\s+/);
      const colName = cleanIdent(parts[0]);
      if (TENANT_COL_NAMES.includes(colName)) {
        tenantCol = colName;
        tenantColType = (parts[1] || 'uuid').toLowerCase().replace(/\(.*\)/, '');
        tenantColNotNull = /\bNOT\s+NULL\b/i.test(line);
        break;
      }
    }

    tables.set(tableName, {
      name: tableName,
      tenantCol,
      tenantColType,
      tenantColNotNull,
      rlsEnabled: false,
      rlsForced: false,
      hasTenantIndex: false,
      policies: [],
    });
  }

  // Extract ALTER TABLE ENABLE / FORCE ROW LEVEL SECURITY
  const rlsRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\s*;/gi;
  while ((m = rlsRe.exec(sql)) !== null) {
    const tName = cleanIdent(m[1]);
    const mode = m[2].toUpperCase();
    const tbl = tables.get(tName);
    if (tbl) {
      if (mode === 'ENABLE') tbl.rlsEnabled = true;
      if (mode === 'FORCE') tbl.rlsForced = true;
    }
  }

  // Extract ALTER TABLE ... ALTER COLUMN <tenantCol> SET NOT NULL
  const setNotNullRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+ALTER\s+COLUMN\s+([a-zA-Z0-9_"]+)\s+SET\s+NOT\s+NULL\s*;/gi;
  while ((m = setNotNullRe.exec(sql)) !== null) {
    const tName = cleanIdent(m[1]);
    const cName = cleanIdent(m[2]);
    const tbl = tables.get(tName);
    if (tbl && tbl.tenantCol === cName) tbl.tenantColNotNull = true;
  }

  // Extract CREATE POLICY statements
  const policyRe = /CREATE\s+POLICY\s+([a-zA-Z0-9_."]+)\s+ON\s+([a-zA-Z0-9_."]+)([\s\S]*?);/gi;
  while ((m = policyRe.exec(sql)) !== null) {
    const policyName = cleanIdent(m[1]);
    const tName = cleanIdent(m[2]);
    const clause = m[3];
    const tbl = tables.get(tName);
    if (!tbl) continue;

    const usingMatch = clause.match(/USING\s*\(([\s\S]*?)\)(?:\s+WITH\s+CHECK|\s*$)/i);
    const checkMatch = clause.match(/WITH\s+CHECK\s*\(([\s\S]*?)\)\s*$/i);
    const usingExpr = usingMatch ? usingMatch[1].trim() : null;
    const checkExpr = checkMatch ? checkMatch[1].trim() : null;

    const isWideOpen =
      (usingExpr && /^\s*true\s*$/i.test(usingExpr)) ||
      (checkExpr && /^\s*true\s*$/i.test(checkExpr));

    tbl.policies.push({
      name: policyName,
      usingExpr,
      checkExpr,
      isWideOpen: Boolean(isWideOpen),
      hasWithCheck: Boolean(checkExpr),
    });
  }

  // Extract CREATE INDEX statements
  const indexRe = /CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z0-9_."]+\s+ON\s+([a-zA-Z0-9_."]+)\s*(?:USING\s+\w+\s*)?\(([^)]+)\)/gi;
  while ((m = indexRe.exec(sql)) !== null) {
    const tName = cleanIdent(m[1]);
    const cols = m[2].split(',').map((c) => cleanIdent(c.split(/\s+/)[0]));
    const tbl = tables.get(tName);
    if (tbl && tbl.tenantCol && cols[0] === tbl.tenantCol) {
      tbl.hasTenantIndex = true;
    }
  }

  // Detect SECURITY DEFINER functions missing SET search_path
  const secDefRe = /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+)[\s\S]*?SECURITY\s+DEFINER([\s\S]*?);/gi;
  const unsafeSecDefFunctions = [];
  while ((m = secDefRe.exec(sql)) !== null) {
    const fnName = cleanIdent(m[1]);
    const fullMatch = m[0];
    if (!/SET\s+search_path\s*=/i.test(fullMatch)) {
      unsafeSecDefFunctions.push(fnName);
    }
  }

  return {
    tables: Array.from(tables.values()),
    unsafeSecDefFunctions,
  };
}

export function scanApiCode(apiCode) {
  const code = String(apiCode ?? '');
  const hasServiceRoleLeak =
    /SUPABASE_SERVICE_ROLE_KEY|service_role['"]?\s*[:=]\s*['"][A-Za-z0-9._-]{12,}|eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9._-]+/i.test(
      code
    );
  const hasClientTrustedTenant =
    /(req\.body|req\.params|req\.query|request\.json\(\))\s*\.?\s*(tenant_id|tenantId|org_id|orgId|organization_id|user_id|userId)/i.test(
      code
    );
  return { hasServiceRoleLeak, hasClientTrustedTenant };
}

// ---------------------------------------------------------------------------
// 2. SHA-256 Hash-Chained Audit Proof (reused from E:\longrunB2B audit-service.ts)
// ---------------------------------------------------------------------------

async function sha256Hex(payload) {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const buf = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(payload).digest('hex');
}

export async function computeAuditHash(inp) {
  return sha256Hex([
    inp.prevHash, inp.project, String(inp.seq), inp.actorId,
    inp.action, inp.afterJson, inp.createdAt,
  ].join('|'));
}

export class RlsAuditChain {
  constructor(project = 'saas-prod') {
    this.project = project;
    this.entries = [];
  }

  async append({ actorId = 'tenantwall-engine', action, after, createdAt }) {
    const last = this.entries[this.entries.length - 1];
    const seq = last ? last.seq + 1 : 1;
    const prev_hash = last ? last.entry_hash : 'GENESIS';
    const ts = createdAt || new Date().toISOString();
    const after_json = JSON.stringify(after);
    const entry_hash = await computeAuditHash({
      prevHash: prev_hash, project: this.project, seq, actorId, action, afterJson: after_json, createdAt: ts,
    });
    const row = { id: `rls-aud-${String(seq).padStart(4, '0')}`, project: this.project, seq, actor_id: actorId, action, after_json, prev_hash, entry_hash, created_at: ts };
    this.entries.push(row);
    return row;
  }

  async verifyChain() {
    let expectedPrev = 'GENESIS', latestHash = null;
    for (const row of this.entries) {
      if (row.prev_hash !== expectedPrev) return { valid: false, checkedCount: this.entries.length, brokenAtId: row.id, reason: `prev_hash broken at seq ${row.seq}` };
      const rec = await computeAuditHash({
        prevHash: row.prev_hash, project: row.project, seq: row.seq, actorId: row.actor_id, action: row.action, afterJson: row.after_json, createdAt: row.created_at,
      });
      if (rec !== row.entry_hash) return { valid: false, checkedCount: this.entries.length, brokenAtId: row.id, reason: `entry_hash tampered at seq ${row.seq}` };
      expectedPrev = row.entry_hash; latestHash = row.entry_hash;
    }
    return { valid: true, checkedCount: this.entries.length, brokenAtId: null, reason: null, latestHash };
  }
}

// ---------------------------------------------------------------------------
// 3. 10-Rule Multi-Tenant Isolation Auditor
// ---------------------------------------------------------------------------

export async function runRlsAudit({ sql = '', apiCode = '', project = 'saas-prod', auditChain = null }) {
  const chain = auditChain || new RlsAuditChain(project);
  const parsed = parsePostgresSchema(sql);
  const apiScan = scanApiCode(apiCode);
  const tenantTables = parsed.tables.filter((t) => t.tenantCol !== null);

  const findings = [];
  const add = (id, passed, detail) => {
    const meta = RLS_RULES.find((r) => r.id === id);
    findings.push({ ...meta, passed, detail });
  };

  const missingEnable = tenantTables.filter((t) => !t.rlsEnabled).map((t) => t.name);
  add('RLS-001', tenantTables.length > 0 && missingEnable.length === 0,
    tenantTables.length === 0
      ? 'No multi-tenant tables detected in SQL input.'
      : missingEnable.length === 0
        ? `All ${tenantTables.length} tenant table(s) have ENABLE ROW LEVEL SECURITY.`
        : `RLS disabled (relrowsecurity=false) on: ${missingEnable.join(', ')}.`);

  const missingForce = tenantTables.filter((t) => !t.rlsForced).map((t) => t.name);
  add('RLS-002', tenantTables.length > 0 && missingForce.length === 0,
    missingForce.length === 0 && tenantTables.length > 0
      ? `FORCE ROW LEVEL SECURITY enforced on all ${tenantTables.length} tenant table(s).`
      : `Missing FORCE ROW LEVEL SECURITY on: ${missingForce.join(', ') || 'none'}.`);

  const wideOpenTables = tenantTables.filter((t) => t.policies.some((p) => p.isWideOpen)).map((t) => t.name);
  add('RLS-003', wideOpenTables.length === 0,
    wideOpenTables.length === 0
      ? 'No wide-open USING (true) / WITH CHECK (true) policies found.'
      : `CRITICAL cross-tenant leak: wide-open (true) policy on ${wideOpenTables.join(', ')}.`);

  const missingCheck = tenantTables
    .filter((t) => t.policies.length > 0 && t.policies.some((p) => !p.hasWithCheck))
    .map((t) => t.name);
  add('RLS-004', tenantTables.length > 0 && missingCheck.length === 0 && tenantTables.every((t) => t.policies.length > 0),
    missingCheck.length === 0 && tenantTables.every((t) => t.policies.length > 0)
      ? 'Every RLS policy enforces a matching WITH CHECK write guard.'
      : `Missing WITH CHECK write guard on: ${(missingCheck.length ? missingCheck : tenantTables.filter((t) => !t.policies.length).map((t) => t.name)).join(', ')}.`);

  const nullableTenant = tenantTables.filter((t) => !t.tenantColNotNull).map((t) => `${t.name}.${t.tenantCol}`);
  add('RLS-005', tenantTables.length > 0 && nullableTenant.length === 0,
    nullableTenant.length === 0 && tenantTables.length > 0
      ? 'All tenant isolation columns enforce NOT NULL.'
      : `Nullable tenant column(s): ${nullableTenant.join(', ')}.`);

  const missingIndex = tenantTables.filter((t) => !t.hasTenantIndex).map((t) => `${t.name}(${t.tenantCol})`);
  add('RLS-006', tenantTables.length > 0 && missingIndex.length === 0,
    missingIndex.length === 0 && tenantTables.length > 0
      ? 'Leading B-Tree tenant index present on every tenant table.'
      : `Missing leading tenant index on: ${missingIndex.join(', ')}.`);

  add('RLS-007', !apiScan.hasServiceRoleLeak,
    !apiScan.hasServiceRoleLeak
      ? 'No hardcoded service_role secrets detected in API snippet.'
      : 'CRITICAL: SUPABASE_SERVICE_ROLE_KEY or hardcoded JWT secret found in API/client code.');

  add('RLS-008', !apiScan.hasClientTrustedTenant,
    !apiScan.hasClientTrustedTenant
      ? 'No direct client-supplied req.body/params tenant_id trust detected.'
      : 'IDOR risk: API handler reads tenant_id/user_id directly from client request body/params.');

  add('RLS-009', parsed.unsafeSecDefFunctions.length === 0,
    parsed.unsafeSecDefFunctions.length === 0
      ? 'All SECURITY DEFINER functions pin search_path (or none present).'
      : `SECURITY DEFINER function(s) missing SET search_path: ${parsed.unsafeSecDefFunctions.join(', ')}.`);

  const noPolicies = tenantTables.filter((t) => t.policies.length === 0).map((t) => t.name);
  add('RLS-010', tenantTables.length > 0 && noPolicies.length === 0,
    noPolicies.length === 0 && tenantTables.length > 0
      ? 'Explicit RLS policies exist on all tenant tables.'
      : `Missing CREATE POLICY definitions on: ${noPolicies.join(', ')}.`);

  const totalWeight = RLS_RULES.reduce((s, r) => s + r.weight, 0);
  const earnedWeight = findings.filter((f) => f.passed).reduce((s, f) => s + f.weight, 0);
  const score = Math.round((earnedWeight / totalWeight) * 100);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  const criticalFails = findings.filter((f) => !f.passed && f.severity === 'CRITICAL').length;
  const highFails = findings.filter((f) => !f.passed && f.severity === 'HIGH').length;

  await chain.append({
    action: 'RLS_ISOLATION_AUDIT',
    after: { score, grade, criticalFails, highFails, tablesChecked: tenantTables.length },
  });

  const chainProof = await chain.verifyChain();

  return {
    project,
    score,
    grade,
    criticalFails,
    highFails,
    passedCount: findings.filter((f) => f.passed).length,
    totalRules: findings.length,
    tables: parsed.tables,
    tenantTables,
    findings,
    auditChain: chainProof,
    auditEntries: chain.entries,
  };
}

// ---------------------------------------------------------------------------
// 4. Hardening SQL Migration Patch + Cross-Tenant Pen-Test Generator
// ---------------------------------------------------------------------------

export function generateHardeningBundle({ sql = '', authMode = 'postgres-guc' }) {
  const parsed = parsePostgresSchema(sql);
  const tenantTables = parsed.tables.filter((t) => t.tenantCol !== null);

  const patchLines = [
    '-- ============================================================================',
    '-- TenantWall RLS — Production Hardening Migration Patch (Expand-and-Contract)',
    `-- Auth Claim Mode: ${authMode === 'supabase-jwt' ? "Supabase JWT (auth.jwt() ->> 'tenant_id')" : "Postgres Session GUC (current_setting('app.current_tenant_id', true))"}`,
    '-- ============================================================================',
    '',
  ];

  const penTestLines = [
    '-- ============================================================================',
    '-- TenantWall RLS — Automated CI Cross-Tenant Isolation Penetration Test SQL',
    '-- Run inside CI against staging Postgres; fails transaction if ANY row leaks.',
    '-- ============================================================================',
    'BEGIN;',
    '',
  ];

  for (const t of tenantTables) {
    const cast = t.tenantColType === 'uuid' ? '::uuid' : '';
    const claimExpr =
      authMode === 'supabase-jwt'
        ? t.tenantCol === 'user_id'
          ? 'auth.uid()'
          : `(auth.jwt() ->> '${t.tenantCol}')${cast}`
        : `current_setting('app.current_tenant_id', true)${cast}`;

    patchLines.push(`-- Harden table: ${t.name} (isolation column: ${t.tenantCol})`);
    if (!t.tenantColNotNull) {
      patchLines.push(`-- Step 1 (Contract after backfill): enforce NOT NULL`);
      patchLines.push(`ALTER TABLE ${t.name} ALTER COLUMN ${t.tenantCol} SET NOT NULL;`);
    }
    if (!t.rlsEnabled) {
      patchLines.push(`ALTER TABLE ${t.name} ENABLE ROW LEVEL SECURITY;`);
    }
    if (!t.rlsForced) {
      patchLines.push(`ALTER TABLE ${t.name} FORCE ROW LEVEL SECURITY;`);
    }
    for (const p of t.policies.filter((pol) => pol.isWideOpen || !pol.hasWithCheck)) {
      patchLines.push(`DROP POLICY IF EXISTS ${p.name} ON ${t.name};`);
    }
    patchLines.push(
      `DROP POLICY IF EXISTS tenantwall_${t.name}_isolation ON ${t.name};`,
      `CREATE POLICY tenantwall_${t.name}_isolation ON ${t.name}`,
      `  FOR ALL`,
      `  USING (${t.tenantCol} = ${claimExpr})`,
      `  WITH CHECK (${t.tenantCol} = ${claimExpr});`
    );
    if (!t.hasTenantIndex) {
      patchLines.push(
        `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_${t.name}_${t.tenantCol} ON ${t.name} (${t.tenantCol});`
      );
    }
    patchLines.push('');

    // Cross-tenant pen-test assertion block
    penTestLines.push(
      `-- Assert Tenant A cannot read Tenant B rows in ${t.name}`,
      `SET LOCAL ROLE app_authenticated;`,
      `SET LOCAL app.current_tenant_id = '11111111-1111-1111-1111-111111111111';`,
      `DO $$ DECLARE leaked INT; BEGIN`,
      `  SELECT COUNT(*) INTO leaked FROM ${t.name} WHERE ${t.tenantCol}::text <> '11111111-1111-1111-1111-111111111111';`,
      `  IF leaked > 0 THEN RAISE EXCEPTION 'CROSS_TENANT_LEAK on ${t.name}: % rows exposed', leaked; END IF;`,
      `END $$;`,
      ''
    );
  }

  for (const fn of parsed.unsafeSecDefFunctions) {
    patchLines.push(`-- Pin search_path on SECURITY DEFINER function: ${fn}`);
    patchLines.push(`ALTER FUNCTION ${fn}() SET search_path = public, pg_temp;`, '');
  }

  penTestLines.push('ROLLBACK; -- Non-destructive CI isolation check passed');

  // Build fully hardened SQL snapshot (strips wide-open/incomplete policies & fixes SECURITY DEFINER for clean re-audit)
  let hardenedSql = String(sql ?? '');
  hardenedSql = hardenedSql.replace(/CREATE\s+POLICY\s+[a-zA-Z0-9_."]+\s+ON\s+[a-zA-Z0-9_."]+[\s\S]*?;/gi, '');
  hardenedSql = hardenedSql.replace(/SECURITY\s+DEFINER/gi, 'SECURITY DEFINER SET search_path = public, pg_temp');
  hardenedSql = `${hardenedSql.trim()}\n\n${patchLines.join('\n')}`;

  const hardenedApiCode = `// Hardened Multi-Tenant Transaction Middleware (Zero IDOR, Zero service_role)
export async function withTenantContext(pool, verifiedJwt, handler) {
  const tenantId = verifiedJwt?.claims?.tenant_id; // NEVER read from req.body or req.params
  if (!tenantId) throw new Error('Unauthorized: missing verified tenant claim');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
    const result = await handler(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}`;

  return {
    patchSql: patchLines.join('\n'),
    penTestSql: penTestLines.join('\n'),
    hardenedSql,
    hardenedApiCode,
  };
}
