import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, basename, extname } from 'node:path';
import { scanText } from './secrets.js';
import { dedupe } from './scan-url.js';

const SKIP_DIRS = new Set(['node_modules', '.git', '.next/cache', '.vercel', '.turbo', '.cache', 'coverage', '.venv', 'venv', '__pycache__', '.svelte-kit/output']);
const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '.html', '.htm', '.vue', '.svelte', '.astro',
  '.map', '.yml', '.yaml', '.toml', '.sql', '.py', '.env', '.txt', '.md', '.ini', '.cfg', '.conf', '.sh', '.php', '.rb', '.go']);
const MAX_FILE = 5 * 1024 * 1024;

// Env prefixes that are inlined into browser bundles by popular frameworks.
const PUBLIC_PREFIXES = ['NEXT_PUBLIC_', 'VITE_', 'PUBLIC_', 'REACT_APP_', 'EXPO_PUBLIC_', 'NUXT_PUBLIC_', 'GATSBY_'];
const SECRET_WORDS = /(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|SK_LIVE|ADMIN|WEBHOOK|OPENAI|ANTHROPIC|GROQ|GEMINI_API|STRIPE_SECRET|ACCESS_TOKEN)/;

async function* walk(dir, root) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const full = join(dir, e.name);
    const rel = relative(root, full);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name) || SKIP_DIRS.has(rel)) continue;
      yield* walk(full, root);
    } else if (e.isFile()) {
      yield full;
    }
  }
}

function isEnvName(name) {
  return name === '.env' || name.startsWith('.env.') || name.endsWith('.env');
}

/** Very small .gitignore matcher: handles plain names, globs with *, and leading/trailing slashes. */
export function gitignoreCovers(gitignoreText, fileName) {
  const lines = gitignoreText.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  let covered = false;
  for (const raw of lines) {
    const negate = raw.startsWith('!');
    const pat = raw.replace(/^!/, '').replace(/^\//, '').replace(/\/$/, '');
    const re = new RegExp('^' + pat.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
    if (re.test(fileName)) covered = !negate;
  }
  return covered;
}

/** Check SQL migrations for tables created without Row Level Security. */
export function checkMigrations(sqlByFile) {
  const created = new Map();
  const rls = new Set();
  const granted = new Set();
  let grantAll = false;
  const openPolicies = [];
  for (const [file, sql] of sqlByFile) {
    const createRe = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?([a-zA-Z_][\w]*)"?/gi;
    let m;
    while ((m = createRe.exec(sql)) !== null) {
      if (!created.has(m[1].toLowerCase())) created.set(m[1].toLowerCase(), file);
    }
    const rlsRe = /alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:"?public"?\.)?"?([a-zA-Z_][\w]*)"?\s+enable\s+row\s+level\s+security/gi;
    while ((m = rlsRe.exec(sql)) !== null) rls.add(m[1].toLowerCase());
    // Explicit grants to the API roles. Since 2026 Supabase no longer exposes new public tables
    // to the Data API without a grant, so a grant is what makes a table reachable.
    const grantRe = /grant\s+[\w\s,]+?\s+on\s+(?:table\s+)?((?:"?public"?\.)?"?[a-zA-Z_][\w]*"?(?:\s*,\s*(?:"?public"?\.)?"?[a-zA-Z_][\w]*"?)*)\s+to\s+([\w\s,]+)/gi;
    while ((m = grantRe.exec(sql)) !== null) {
      if (!/\b(?:anon|authenticated|public)\b/i.test(m[2])) continue;
      for (const t of m[1].split(',')) granted.add(t.trim().replace(/^"?public"?\./i, '').replace(/"/g, '').toLowerCase());
    }
    if (/grant\s+[\w\s,]+?\s+on\s+all\s+tables\s+in\s+schema\s+public\s+to\s+[\w\s,]*\b(?:anon|authenticated)\b/i.test(sql)) grantAll = true;
    const polRe = /create\s+policy\s+"?([^"\n]+?)"?\s+on\s+(?:"?public"?\.)?"?([a-zA-Z_][\w]*)"?([\s\S]*?);/gi;
    while ((m = polRe.exec(sql)) !== null) {
      const body = m[3];
      if (/using\s*\(\s*true\s*\)/i.test(body) && !/for\s+select\s+to\s+service_role/i.test(body)) {
        openPolicies.push({ policy: m[1], table: m[2], file });
      }
    }
  }
  const findings = [];
  for (const [table, file] of created) {
    if (!rls.has(table)) {
      const exposed = grantAll || granted.has(table);
      findings.push({
        id: 'migration-no-rls', severity: exposed ? 'critical' : 'high',
        title: exposed ? `Table "${table}" is granted to anon/authenticated without Row Level Security` : `Table "${table}" is created without Row Level Security`,
        location: file,
        fix: exposed
          ? `Anyone with your public key can read and change it. Add: alter table public."${table}" enable row level security; and write policies for who may read and write it.`
          : `Add: alter table public."${table}" enable row level security; and write policies. On Supabase projects from before the 2026 change, public tables are exposed to the Data API by default; on newer ones only after a grant, but RLS is still the only thing that protects the rows once it is granted.`,
      });
    }
  }
  for (const p of openPolicies) {
    findings.push({
      id: 'migration-open-policy', severity: /(order|customer|user|profile|payment|address|invoice)/i.test(p.table) ? 'high' : 'medium',
      title: `Policy "${p.policy}" on "${p.table}" uses USING (true), which lets everyone through`,
      location: p.file,
      fix: 'Replace USING (true) with a real condition such as auth.uid() = user_id, unless the table is meant to be fully public (for example a product catalog).',
    });
  }
  return findings;
}

/** Scan a local project or build folder. */
export async function scanDir(dir, { log = () => {} } = {}) {
  const findings = [];
  const notes = [];
  const sql = [];
  let files = 0;
  let gitignore = null;
  let supabaseSignals = 0;
  try {
    gitignore = await readFile(join(dir, '.gitignore'), 'utf8');
  } catch {
    // none
  }

  for await (const file of walk(dir, dir)) {
    const name = basename(file);
    const ext = extname(name).toLowerCase();
    const rel = relative(dir, file);
    if (!TEXT_EXT.has(ext) && !isEnvName(name)) continue;
    let st;
    try { st = await stat(file); } catch { continue; }
    if (st.size > MAX_FILE) continue;
    let text;
    try { text = await readFile(file, 'utf8'); } catch { continue; }
    files++;

    let envIgnored = false;
    if (isEnvName(name) && !name.endsWith('.example') && !name.endsWith('.sample') && !name.endsWith('.template')) {
      envIgnored = gitignore !== null && (gitignoreCovers(gitignore, name) || gitignoreCovers(gitignore, rel));
      if (gitignore !== null && !envIgnored) {
        findings.push({ id: 'env-not-ignored', severity: 'high', title: `${rel} is not in .gitignore`, location: rel,
          fix: `Add "${name}" (or ".env*") to .gitignore. If it was already committed, rotate the secrets inside and remove it from git history.` });
      }
      for (const line of text.split(/\r?\n/)) {
        const m = /^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$/.exec(line);
        if (!m) continue;
        const [, key, value] = m;
        const prefix = PUBLIC_PREFIXES.find((p) => key.startsWith(p));
        if (prefix && SECRET_WORDS.test(key.slice(prefix.length)) && value.trim() && !/PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY/.test(key)) {
          findings.push({ id: 'public-env-secret', severity: 'critical', title: `${key} looks like a secret but the ${prefix} prefix ships it to the browser`, location: rel,
            fix: `Rename it without the ${prefix} prefix and only read it in server code (API route, server action, edge function).` });
        }
      }
    }

    if (ext === '.sql') sql.push([rel, text]);
    if ((name === 'package.json' && /"@supabase\/(?:supabase-js|ssr)"/.test(text)) || (name === 'config.toml' && /(?:^|\/)supabase\//.test(rel)) || /from\s+['"]@supabase\/supabase-js['"]/.test(text) || /^\s*(?:from|import)\s+supabase\b/m.test(text)) supabaseSignals++;
    // A secret inside a git-ignored .env file is exactly where it belongs, unless the
    // public-prefix check above already flagged it.
    if (envIgnored) continue;
    // Do not flag obvious examples and test fixtures as hard leaks.
    const res = scanText(text, rel);
    const isExample = /(\.example|\.sample|\.template|__tests__|\.test\.|\.spec\.|fixtures?\/)/i.test(rel);
    for (const f of res.findings) {
      if (isExample) f.severity = 'low';
      findings.push(f);
    }
  }

  // Row Level Security matters where tables are reachable through Supabase's Data API (PostgREST).
  // Plain Postgres with Prisma or Drizzle behind your own server does not expose tables to the browser.
  const supaSql = sql.filter(([rel]) => /(?:^|\/)supabase\//.test(rel));
  const usesSupabase = supaSql.length > 0 || supabaseSignals > 0;
  if (sql.length && usesSupabase) {
    findings.push(...checkMigrations(supaSql.length ? supaSql : sql));
    notes.push(`Checked ${(supaSql.length ? supaSql : sql).length} SQL file(s) for Row Level Security.`);
  } else if (sql.length) notes.push(`Found ${sql.length} SQL file(s) but no sign of Supabase, so the Row Level Security check was skipped (tables are not exposed to browsers by plain Postgres).`);
  notes.push(`Scanned ${files} file(s) in ${dir}.`);
  if (gitignore === null) notes.push('No .gitignore found at the folder root, skipped the committed-.env check.');
  log(`Scanned ${files} files`);
  return { target: dir, mode: 'dir', findings: dedupe(findings), notes };
}
