import test from 'node:test';
import assert from 'node:assert/strict';
import {
  runRlsAudit,
  generateHardeningBundle,
  RlsAuditChain,
} from '../src/tenantwall-engine.mjs';

const VIBE_CODED_SQL = `
CREATE TABLE invoices (
  id uuid PRIMARY KEY,
  tenant_id uuid,
  amount_cents integer NOT NULL
);

CREATE TABLE customers (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  email text NOT NULL
);

ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
CREATE POLICY allow_all_customers ON customers FOR ALL USING (true);

CREATE OR REPLACE FUNCTION get_invoice_count() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$
  SELECT count(*)::integer FROM invoices;
$$;
`;

const VIBE_CODED_API = `
const supabase = createClient(URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
app.get('/api/invoices', async (req, res) => {
  const { data } = await supabase.from('invoices').select('*').eq('tenant_id', req.query.tenant_id);
  res.json(data);
});
`;

test('Detects disabled RLS, wide-open USING(true), missing WITH CHECK, nullable tenant_id, missing index, service_role leak, IDOR, and unsafe SECURITY DEFINER', async () => {
  const chain = new RlsAuditChain('vibecoded-saas');
  const before = await runRlsAudit({
    sql: VIBE_CODED_SQL,
    apiCode: VIBE_CODED_API,
    project: 'vibecoded-saas',
    auditChain: chain,
  });

  assert.ok(before.score <= 15, `Expected broken vibe-coded score <= 15, got ${before.score}`);
  assert.ok(before.criticalFails >= 4);
  assert.equal(before.auditChain.valid, true);

  // Generate one-click hardening bundle & re-audit
  const bundle = generateHardeningBundle({ sql: VIBE_CODED_SQL, authMode: 'postgres-guc' });
  assert.match(bundle.patchSql, /ENABLE ROW LEVEL SECURITY/);
  assert.match(bundle.patchSql, /FORCE ROW LEVEL SECURITY/);
  assert.match(bundle.patchSql, /WITH CHECK/);
  assert.match(bundle.penTestSql, /CROSS_TENANT_LEAK/);

  const after = await runRlsAudit({
    sql: bundle.hardenedSql,
    apiCode: bundle.hardenedApiCode,
    project: 'vibecoded-saas',
    auditChain: chain,
  });

  assert.equal(after.score, 100);
  assert.equal(after.criticalFails, 0);
  assert.equal(after.highFails, 0);
  assert.equal(after.auditChain.valid, true);
  assert.equal(after.auditChain.checkedCount, 2);
});

test('SHA-256 SOC 2 audit chain detects tampered isolation scores immediately', async () => {
  const chain = new RlsAuditChain('soc2-check');
  await chain.append({ action: 'BASELINE', after: { score: 10 } });
  await chain.append({ action: 'REMEDIATED', after: { score: 100 } });

  assert.equal((await chain.verifyChain()).valid, true);
  chain.entries[0].after_json = JSON.stringify({ score: 100 });
  const tampered = await chain.verifyChain();
  assert.equal(tampered.valid, false);
  assert.equal(tampered.brokenAtId, 'rls-aud-0001');
});
