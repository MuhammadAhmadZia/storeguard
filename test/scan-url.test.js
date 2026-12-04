import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanUrl } from '../src/scan-url.js';
import { probeSupabase } from '../src/probes.js';
import { FAKE, serve } from './helpers.js';

const html = `<!doctype html><html><head>
<script type="module" src="/assets/index-abc.js"></script>
<link rel="modulepreload" href="/assets/vendor-1.js">
<script src="http://cdn.example.com/old.js"></script>
</head><body><div id="root"></div></body></html>`;

test('scans bundles, chunks, source maps and exposed files', async () => {
  const srv = await serve({
    '/': { body: html, headers: { 'content-type': 'text/html', 'set-cookie': 'session_id=abc; Path=/' } },
    '/assets/index-abc.js': { body: `import("./chunk-9.js");const a="${FAKE.supabaseUrl}",b="${FAKE.anonJwt}";\n//# sourceMappingURL=index-abc.js.map`, headers: { 'content-type': 'text/javascript' } },
    '/assets/chunk-9.js': { body: `fetch("x",{headers:{Authorization:"Bearer ${FAKE.openai}"}})`, headers: { 'content-type': 'text/javascript' } },
    '/assets/vendor-1.js': { body: 'export const v=1', headers: { 'content-type': 'text/javascript' } },
    '/assets/index-abc.js.map': { body: JSON.stringify({ version: 3, sources: ['src/pay.ts'], sourcesContent: [`const s="${FAKE.stripeLive}"`] }), headers: { 'content-type': 'application/json' } },
    '/.env': { body: `DATABASE_URL=postgres://x\nSTRIPE_SECRET_KEY=${FAKE.stripeLive}\n`, headers: { 'content-type': 'text/plain' } },
    '*': { body: html },
  });
  try {
    const r = await scanUrl(srv.url + '/', {});
    const ids = new Set(r.findings.map((f) => f.id));
    assert.ok(ids.has('openai-project'), 'finds key in lazy chunk');
    assert.ok(ids.has('stripe-secret-live'), 'finds key in source map / .env');
    assert.ok(ids.has('exposed-file'), 'finds public .env');
    assert.ok(ids.has('source-maps'));
    assert.ok(ids.has('no-https'));
    assert.ok(ids.has('header-csp'));
    assert.ok(ids.has('cookie-flags'));
    // SPA fallback for /.git/HEAD returns HTML and must NOT be flagged
    assert.equal(r.findings.filter((f) => f.title.includes('.git')).length, 0);
    assert.ok(r.notes.some((n) => n.includes('NOT tested')), 'probe skipped without --authorized');
  } finally {
    await srv.close();
  }
});

test('Supabase probe reports readable sensitive tables without printing values', async () => {
  const srv = await serve({
    '/rest/v1/': { body: JSON.stringify({ paths: { '/': {}, '/orders': {}, '/products': {}, '/rpc/fn': {} } }), headers: { 'content-type': 'application/json' } },
    '/rest/v1/orders': { body: JSON.stringify([{ id: 1, email: 'buyer@example.com', total: 50 }]), headers: { 'content-type': 'application/json' } },
    '/rest/v1/products': { body: '[]', headers: { 'content-type': 'application/json' } },
  });
  try {
    const r = await probeSupabase(srv.url, FAKE.anonJwt);
    const orders = r.findings.find((f) => f.id === 'supabase-table-readable');
    assert.ok(orders);
    assert.equal(orders.severity, 'critical');
    assert.ok(orders.evidence.includes('email'));
    assert.ok(!JSON.stringify(r.findings).includes('buyer@example.com'), 'never prints row values');
    assert.deepEqual(r.tablesChecked.sort(), ['orders', 'products']);
  } finally {
    await srv.close();
  }
});
