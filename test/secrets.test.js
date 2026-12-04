import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText, mask } from '../src/secrets.js';
import { FAKE } from './helpers.js';

test('detects OpenAI and Stripe secret keys', () => {
  const r = scanText(`const k="${FAKE.openai}"; const s='${FAKE.stripeLive}'`, 'bundle.js');
  const ids = r.findings.map((f) => f.id).sort();
  assert.deepEqual(ids, ['openai-project', 'stripe-secret-live']);
  assert.ok(r.findings.every((f) => !f.evidence.includes(FAKE.openai)), 'values must be masked');
});

test('does not flag Stripe publishable keys', () => {
  const r = scanText('pk' + '_live_' + 'a'.repeat(24), 'x.js');
  assert.equal(r.findings.length, 0);
});

test('classifies Supabase JWTs by role', () => {
  const r = scanText(`createClient("${FAKE.supabaseUrl}","${FAKE.anonJwt}"); x="${FAKE.serviceJwt}"`, 'x.js');
  assert.deepEqual(r.supabase.urls, [FAKE.supabaseUrl]);
  assert.equal(r.supabase.anonKeys.length, 1);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].id, 'supabase-service-role');
  assert.equal(r.findings[0].severity, 'critical');
});

test('mask keeps only a prefix and suffix', () => {
  assert.equal(mask('abcdefghijklmnopqrstuvwxyz'), 'abcdefghij…wxyz');
});
