// Added in the December 2026 re-check: newer key formats, context-aware naming,
// Supabase's 2026 Data API changes, and stricter header and cookie parsing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/secrets.js';
import { checkMigrations } from '../src/scan-dir.js';
import { checkHeaders } from '../src/scan-url.js';
import { probeSupabase } from '../src/probes.js';
import { FAKE, serve } from './helpers.js';

const ids = (t) => scanText(t, 'x.js').findings.map((f) => f.id);
const titles = (t) => scanText(t, 'x.js').findings.map((f) => f.title);

test('newer key formats (cross-checked with gitleaks rules)', () => {
  assert.deepEqual(ids('k="pplx-' + 'a1'.repeat(24) + '"'), ['perplexity']);
  assert.deepEqual(ids('t="sq0atp-' + 'Ab3_'.repeat(6) + '"'), ['square']);
  assert.deepEqual(ids('n="ntn_' + '1'.repeat(11) + 'Ab'.repeat(17) + 'c"'), ['notion']);
  assert.deepEqual(ids('l="lin_api_' + 'a'.repeat(40) + '"'), ['linear']);
  assert.deepEqual(ids('a="pat' + 'A'.repeat(14) + '.' + 'f'.repeat(64) + '"'), ['airtable']);
  assert.deepEqual(ids('s="sk' + '_prod_' + 'Q'.repeat(24) + '"'), ['stripe-secret-live']);
});

test('sk_live_ is named by the code around it; Gemini keys are high, Maps keys stay medium', () => {
  const k = FAKE.stripeLive;
  assert.match(titles(`import Stripe from "stripe"; new Stripe("${k}")`)[0], /^Stripe live secret key/);
  assert.match(titles(`clerkClient({ secretKey: "${k}" })`)[0], /^Clerk live secret key/);
  assert.match(titles(`Paystack("${k}")`)[0], /^Paystack live secret key/);
  assert.match(titles(`const KEY = "${k}"`)[0], /or another service using this prefix/);
  const g = 'AIza' + 'B'.repeat(35);
  const gem = scanText(`fetch("https://generativelanguage.googleapis.com/v1beta/models?key=${g}")`, 'x.js').findings[0];
  assert.equal(gem.id, 'gemini-api-key');
  assert.equal(gem.severity, 'high');
  assert.equal(scanText(`new google.maps.Map(el, { key: "${g}" })`, 'x.js').findings[0].severity, 'medium');
});

test('RLS check knows about explicit grants (Supabase stopped auto-exposing new tables in 2026)', () => {
  const f = checkMigrations([['001.sql', 'create table public.orders (id int);\ngrant select, insert on table public.orders to anon, authenticated;\ncreate table notes (id int);']]);
  const orders = f.find((x) => x.title.includes('"orders"'));
  const notes = f.find((x) => x.title.includes('"notes"'));
  assert.equal(orders.severity, 'critical');
  assert.match(orders.title, /granted to anon/);
  assert.equal(notes.severity, 'high');
  const all = checkMigrations([['002.sql', 'create table carts (id int);\ngrant all on all tables in schema public to anon;']]);
  assert.equal(all[0].severity, 'critical');
  assert.deepEqual(checkMigrations([['003.sql', 'create table carts (id int);\nalter table carts enable row level security;\ngrant select on carts to authenticated;']]), []);
});

test('headers: short HSTS, weak CSP, report-only CSP, cookie attributes parsed properly', () => {
  const h = (o) => new Headers(o);
  const ok = { 'strict-transport-security': 'max-age=31536000', 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin' };
  const run = (extra) => checkHeaders(h({ ...ok, ...extra }), 'https://shop.example/').map((f) => f.id);
  assert.ok(run({ 'strict-transport-security': 'max-age=300', 'content-security-policy': "script-src 'self'" }).includes('header-hsts-short'));
  assert.ok(run({ 'content-security-policy': "script-src 'self' 'unsafe-inline'" }).includes('header-csp-weak'));
  assert.ok(!run({ 'content-security-policy': "script-src 'self' 'unsafe-inline' 'nonce-abc'" }).includes('header-csp-weak'), 'nonces make unsafe-inline ignored by browsers');
  assert.ok(run({ 'content-security-policy': 'img-src *' }).includes('header-csp-weak'), 'no script-src or default-src');
  const ro = checkHeaders(h({ ...ok, 'content-security-policy-report-only': "script-src 'self'" }), 'https://shop.example/').find((f) => f.id === 'header-csp');
  assert.equal(ro.severity, 'low');
  const cookieHeaders = new Headers(ok);
  cookieHeaders.append('set-cookie', 'session=secure-token-123; Path=/; HttpOnly; SameSite=Lax');
  cookieHeaders.append('set-cookie', 'cart_id=1; Path=/; Secure; HttpOnly; SameSite=Lax');
  const ck = checkHeaders(cookieHeaders, 'https://shop.example/').filter((f) => f.id === 'cookie-flags');
  assert.equal(ck.length, 1, 'the word "secure" in a value is not the Secure attribute');
  assert.match(ck[0].title, /"session" is missing Secure/);
});

test('Supabase probe falls back to likely table names when the schema is forbidden (hosted, since April 2026)', async () => {
  const srv = await serve({
    '/rest/v1/': { status: 401, body: JSON.stringify({ message: 'Access to schema is forbidden', hint: 'Accessing the schema via the Data API is only allowed using a secret API key.' }), headers: { 'content-type': 'application/json' } },
    '/rest/v1/shipping_addresses': { body: JSON.stringify([{ id: 1, street: 'x', phone: 'y' }]), headers: { 'content-type': 'application/json' } },
  });
  try {
    const r = await probeSupabase(srv.url, 'sb_publishable_' + 'x'.repeat(30));
    assert.equal(r.schemaForbidden, true);
    assert.equal(r.openApiExposed, false);
    assert.ok(r.findings.some((f) => f.id === 'supabase-table-readable' && f.title.includes('shipping_addresses')));
  } finally { await srv.close(); }
});

test('RLS check runs only for Supabase projects; the CLI demo key is info, not a leak', async () => {
  const { mkdtemp, mkdir, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { scanDir } = await import('../src/scan-dir.js');
  const plain = await mkdtemp(join(tmpdir(), 'sg-'));
  await mkdir(join(plain, 'drizzle'));
  await writeFile(join(plain, 'drizzle', '0000.sql'), 'CREATE TABLE "Chat" (id uuid);');
  const a = await scanDir(plain);
  assert.equal(a.findings.length, 0, 'Drizzle/Prisma on plain Postgres (vercel/chatbot, Shopify shop-chat-agent)');
  assert.ok(a.notes.some((n) => /no sign of Supabase/.test(n)));
  const supa = await mkdtemp(join(tmpdir(), 'sg-'));
  await mkdir(join(supa, 'supabase', 'migrations'), { recursive: true });
  const demo = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.' + 'E'.repeat(43);
  await writeFile(join(supa, 'supabase', 'migrations', '1.sql'), `create table orders (id int);\n-- local: '${demo}'`);
  const b = await scanDir(supa);
  assert.deepEqual(b.findings.map((f) => `${f.id}:${f.severity}`).sort(), ['migration-no-rls:high', 'supabase-demo-key:info']);
});
