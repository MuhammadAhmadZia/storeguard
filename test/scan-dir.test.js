import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanDir, gitignoreCovers, checkMigrations } from '../src/scan-dir.js';
import { FAKE } from './helpers.js';

test('gitignore matcher', () => {
  assert.ok(gitignoreCovers('node_modules\n.env*\n', '.env.local'));
  assert.ok(!gitignoreCovers('node_modules\n', '.env'));
  assert.ok(!gitignoreCovers('.env*\n!.env.example\n', '.env.example'));
});

test('migrations without RLS and open policies are flagged', () => {
  const f = checkMigrations([
    ['001.sql', 'create table public.orders (id int); create table if not exists products (id int); alter table products enable row level security;'],
    ['002.sql', 'create policy "all" on public.products for select using (true);'],
  ]);
  const titles = f.map((x) => x.title).join('\n');
  assert.match(titles, /"orders" is created without Row Level Security/);
  assert.match(titles, /USING \(true\)/);
  assert.ok(!/"products" is created without/.test(titles));
});

test('scans a project folder', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sg-'));
  await writeFile(join(dir, '.gitignore'), 'node_modules\n');
  await writeFile(join(dir, '.env'), `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${FAKE.serviceJwt}\nVITE_STRIPE_PUBLISHABLE_KEY=pk_test_x\n`);
  await mkdir(join(dir, 'src'));
  await writeFile(join(dir, 'src', 'ai.ts'), `const key = "${FAKE.openai}";`);
  await mkdir(join(dir, 'node_modules', 'x'), { recursive: true });
  await writeFile(join(dir, 'node_modules', 'x', 'i.js'), `"${FAKE.stripeLive}"`);
  const r = await scanDir(dir);
  const ids = r.findings.map((f) => f.id);
  assert.ok(ids.includes('env-not-ignored'));
  assert.ok(ids.includes('public-env-secret'));
  assert.ok(ids.includes('supabase-service-role'));
  assert.ok(ids.includes('openai-project'));
  assert.ok(!ids.includes('stripe-secret-live'), 'node_modules is skipped');
  assert.equal(r.findings.filter((f) => f.id === 'public-env-secret').length, 1, 'publishable key is not flagged');
});

test('secrets in a git-ignored .env are not reported', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sg-'));
  await writeFile(join(dir, '.gitignore'), '.env*\n');
  await writeFile(join(dir, '.env.local'), `OPENAI_API_KEY=${FAKE.openai}\n`);
  const r = await scanDir(dir);
  assert.equal(r.findings.length, 0);
});
