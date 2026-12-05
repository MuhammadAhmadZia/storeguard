#!/usr/bin/env node
import { stat, writeFile } from 'node:fs/promises';
import { scanUrl, scanDir, summarize, formatText, formatMarkdown } from '../src/index.js';
import { SEVERITY_ORDER } from '../src/report.js';

const HELP = `storeguard - security scanner for vibe-coded online stores

Usage:
  npx vibe-storeguard <url>                 Scan a live store (passive checks)
  npx vibe-storeguard <url> --authorized    Also test Supabase / Firebase access rules (read-only)
  npx vibe-storeguard <folder>              Scan a local project or build folder (e.g. . or ./dist)

Options:
  --authorized        You own this store or have written permission to test it
  --json              Print JSON instead of text
  --md <file>         Also save a Markdown report to <file>
  --fail-on <level>   Exit with code 1 if any finding is at or above this level
                      (critical, high, medium, low). Default: high
  --max-scripts <n>   Max JavaScript files to fetch (default 60)
  -h, --help          Show this help

Only scan sites you own or are allowed to test.`;

function parseArgs(argv) {
  const opts = { failOn: 'high', maxScripts: 60 };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--authorized') opts.authorized = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--md') opts.md = argv[++i];
    else if (a === '--fail-on') opts.failOn = argv[++i];
    else if (a === '--max-scripts') opts.maxScripts = Number(argv[++i]);
    else rest.push(a);
  }
  opts.target = rest[0];
  return opts;
}

async function isDir(p) {
  try { return (await stat(p)).isDirectory(); } catch { return false; }
}

const opts = parseArgs(process.argv.slice(2));
if (opts.help || !opts.target) {
  console.log(HELP);
  process.exit(opts.help ? 0 : 1);
}
if (!SEVERITY_ORDER.includes(opts.failOn)) {
  console.error(`Unknown --fail-on level "${opts.failOn}"`);
  process.exit(1);
}

const log = opts.json ? () => {} : (m) => console.error(`> ${m}`);
let result;
try {
  result = (await isDir(opts.target))
    ? await scanDir(opts.target, { log })
    : await scanUrl(opts.target, { authorized: opts.authorized, maxScripts: opts.maxScripts, log });
} catch (err) {
  console.error(`storeguard could not finish: ${err.message}`);
  process.exit(2);
}

const summary = summarize(result.findings);
if (opts.json) console.log(JSON.stringify({ ...result, summary }, null, 2));
else console.log(formatText(result));
if (opts.md) await writeFile(opts.md, formatMarkdown(result));

const threshold = SEVERITY_ORDER.indexOf(opts.failOn);
const failed = result.findings.some((f) => SEVERITY_ORDER.indexOf(f.severity) <= threshold);
process.exit(failed ? 1 : 0);
