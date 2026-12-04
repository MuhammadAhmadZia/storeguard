import { httpGet } from './http.js';
import { scanText } from './secrets.js';
import { probeSupabase, probeFirebaseRtdb } from './probes.js';

const EXPOSED_PATHS = [
  { path: '/.env', test: isEnvFile, label: '.env file' },
  { path: '/.env.local', test: isEnvFile, label: '.env.local file' },
  { path: '/.env.production', test: isEnvFile, label: '.env.production file' },
  { path: '/.git/HEAD', test: (t) => /^ref: refs\/heads\//m.test(t), label: '.git directory' },
  { path: '/.git/config', test: (t) => /\[core\]/.test(t), label: '.git/config' },
];

function isEnvFile(text) {
  if (/<html|<!doctype/i.test(text.slice(0, 500))) return false;
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return false;
  const envLike = lines.filter((l) => /^[A-Z_][A-Z0-9_]*\s*=/.test(l.trim()));
  return envLike.length >= Math.max(1, Math.floor(lines.length * 0.6));
}

/** Extract script URLs from HTML. */
export function extractScripts(html, pageUrl) {
  const urls = new Set();
  const inline = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const attrs = m[1];
    const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (src) urls.add(resolve(src[1], pageUrl));
    else if (m[2].trim()) inline.push(m[2]);
  }
  const linkRe = /<link\b([^>]*)>/gi;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = m[1];
    const rel = /\brel\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const href = /\bhref\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (!rel || !href) continue;
    const r = rel[1].toLowerCase();
    if (r.includes('modulepreload') || (r.includes('preload') && /\bas\s*=\s*["']script["']/i.test(attrs))) {
      urls.add(resolve(href[1], pageUrl));
    }
  }
  return { urls: [...urls].filter(Boolean), inline };
}

/** Find further JS chunk paths referenced inside a bundle (Vite, Next.js, Astro patterns). */
export function extractChunkRefs(js, bundleUrl) {
  const out = new Set();
  const re = /["'`]((?:\.{0,2}\/)?(?:[\w@.-]+\/)*[\w@.-]+\.m?js)["'`]/g;
  let m;
  while ((m = re.exec(js)) !== null) {
    const p = m[1];
    if (p.includes('node_modules') || p.length > 200) continue;
    if (!/(assets|chunks|_next|_astro|static|js)\//.test(p) && !p.startsWith('./')) continue;
    const u = resolve(p, bundleUrl);
    if (u) out.add(u);
  }
  return [...out];
}

function resolve(href, base) {
  try {
    return new URL(href, base).toString();
  } catch {
    return null;
  }
}

function sameSite(a, b) {
  try {
    const ha = new URL(a).hostname.split('.').slice(-2).join('.');
    const hb = new URL(b).hostname.split('.').slice(-2).join('.');
    return ha === hb;
  } catch {
    return false;
  }
}

export function checkHeaders(headers, url) {
  const findings = [];
  const get = (h) => headers.get(h);
  const isHttps = url.startsWith('https://');
  const csp = get('content-security-policy');
  if (!csp) {
    findings.push({ id: 'header-csp', severity: 'medium', title: 'No Content-Security-Policy header', location: url,
      fix: 'Add a CSP that limits script sources. Even a basic one blocks many injected scripts (card skimmers, XSS).' });
  }
  const hsts = get('strict-transport-security');
  if (isHttps && !hsts) {
    findings.push({ id: 'header-hsts', severity: 'medium', title: 'No Strict-Transport-Security (HSTS) header', location: url,
      fix: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains' });
  } else if (isHttps && hsts) {
    const age = Number((/max-age\s*=\s*"?(\d+)/i.exec(hsts) || [])[1] || 0);
    if (age < 15552000) findings.push({ id: 'header-hsts-short', severity: 'low', title: `HSTS max-age is only ${age} seconds`, location: url, evidence: hsts,
      fix: 'Use at least six months (max-age=15552000), ideally a year (31536000), so browsers keep forcing HTTPS between visits.' });
  }
  if (csp) {
    const script = (/(?:^|;)\s*script-src\s+([^;]*)/i.exec(csp) || /(?:^|;)\s*default-src\s+([^;]*)/i.exec(csp) || [])[1] || '';
    const weak = /'unsafe-inline'/.test(script) && !/'nonce-|'sha(?:256|384|512)-|'strict-dynamic'/.test(script);
    if (!script || weak || /(?:^|\s)(?:\*|https:|http:)(?:\s|$)/.test(script)) {
      findings.push({ id: 'header-csp-weak', severity: 'low', title: `Content-Security-Policy does not restrict scripts${weak ? " ('unsafe-inline' without nonces or hashes)" : !script ? ' (no script-src or default-src)' : ' (allows any host)'}`, location: url, evidence: csp.slice(0, 160),
        fix: "Use nonces or hashes instead of 'unsafe-inline', and list the hosts you load scripts from. On payment pages PCI DSS 4.0 (requirements 6.4.3 and 11.6.1, mandatory since 31 March 2025) expects an inventory of every script and a way to detect changes; a strict CSP with reporting is the usual way to meet it." });
    }
  } else if (get('content-security-policy-report-only')) {
    const f = findings.find((x) => x.id === 'header-csp');
    if (f) { f.title = 'Content-Security-Policy is only in report-only mode'; f.severity = 'low'; f.fix = 'Report-only is a good first step: review the reports, then send the same policy as Content-Security-Policy so it is enforced.'; }
  }
  if (!get('x-frame-options') && !(csp && /frame-ancestors/i.test(csp))) {
    findings.push({ id: 'header-framing', severity: 'medium', title: 'Page can be framed by other sites (clickjacking)', location: url,
      fix: "Add X-Frame-Options: DENY or CSP frame-ancestors 'self'." });
  }
  if ((get('x-content-type-options') || '').toLowerCase() !== 'nosniff') {
    findings.push({ id: 'header-nosniff', severity: 'low', title: 'Missing X-Content-Type-Options: nosniff', location: url,
      fix: 'Add X-Content-Type-Options: nosniff' });
  }
  if (!get('referrer-policy')) {
    findings.push({ id: 'header-referrer', severity: 'low', title: 'Missing Referrer-Policy header', location: url,
      fix: 'Add Referrer-Policy: strict-origin-when-cross-origin so order and reset-token URLs do not leak to third parties.' });
  }
  const cookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
  for (const c of cookies) {
    const name = c.split('=')[0].trim();
    // Look only at the attributes, not the value (a value could contain the word "secure").
    const lower = c.split(';').slice(1).map((a) => a.trim().toLowerCase().split('=')[0]).join(';');
    const sessionish = /(sess|auth|token|sid|jwt|cart|checkout)/i.test(name);
    if (!sessionish) continue;
    const missing = [];
    const attrs = lower.split(';');
    if (isHttps && !attrs.includes('secure')) missing.push('Secure');
    if (!attrs.includes('httponly')) missing.push('HttpOnly');
    if (!attrs.includes('samesite')) missing.push('SameSite');
    if (missing.length) {
      findings.push({ id: 'cookie-flags', severity: 'medium', title: `Cookie "${name}" is missing ${missing.join(', ')}`, location: url,
        fix: `Set the ${missing.join(', ')} flag(s) on this cookie.` });
    }
  }
  return findings;
}

export function checkMixedContent(html, url) {
  if (!url.startsWith('https://')) {
    return [{ id: 'no-https', severity: 'high', title: 'Store is served over plain HTTP', location: url,
      fix: 'Serve every page over HTTPS and redirect HTTP to HTTPS. Browsers mark HTTP checkouts as Not Secure.' }];
  }
  const re = /<(?:script|img|iframe|link|form)\b[^>]*(?:src|href|action)\s*=\s*["'](http:\/\/[^"']+)["']/gi;
  const hits = new Set();
  let m;
  while ((m = re.exec(html)) !== null) hits.add(m[1]);
  if (!hits.size) return [];
  return [{ id: 'mixed-content', severity: 'medium', title: `${hits.size} resource(s) or form(s) load over plain HTTP on an HTTPS page`, location: url,
    evidence: [...hits].slice(0, 3).join(', '), fix: 'Change these URLs to https:// so they cannot be tampered with in transit.' }];
}

/**
 * Scan a live URL.
 * @param {string} url
 * @param {{authorized?: boolean, maxScripts?: number, timeoutMs?: number, log?: (msg:string)=>void}} opts
 */
export async function scanUrl(url, opts = {}) {
  const { authorized = false, maxScripts = 60, timeoutMs = 15000, log = () => {} } = opts;
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  const findings = [];
  const notes = [];

  log(`Fetching ${url}`);
  const page = await httpGet(url, { timeoutMs });
  const finalUrl = page.url;
  findings.push(...checkHeaders(page.headers, finalUrl));
  findings.push(...checkMixedContent(page.text, finalUrl));

  const supabaseUrls = new Set();
  const anonKeys = new Set();
  const pubKeys = new Set();
  const firebaseDbs = new Set();
  const collect = (res) => {
    findings.push(...res.findings);
    res.supabase.urls.forEach((u) => supabaseUrls.add(u));
    res.supabase.anonKeys.forEach((k) => anonKeys.add(k));
    res.supabase.publishableKeys.forEach((k) => pubKeys.add(k));
    res.firebaseDbUrls.forEach((u) => firebaseDbs.add(u));
  };

  const { urls, inline } = extractScripts(page.text, finalUrl);
  inline.forEach((code, i) => collect(scanText(code, `${finalUrl} (inline script ${i + 1})`)));

  const queue = urls.filter((u) => sameSite(u, finalUrl));
  const done = new Set();
  let sourceMaps = 0;
  while (queue.length && done.size < maxScripts) {
    const js = queue.shift();
    if (done.has(js)) continue;
    done.add(js);
    let res;
    try {
      res = await httpGet(js, { timeoutMs });
    } catch {
      continue;
    }
    if (res.status !== 200) continue;
    collect(scanText(res.text, js));
    for (const ref of extractChunkRefs(res.text, js)) {
      if (!done.has(ref) && sameSite(ref, finalUrl)) queue.push(ref);
    }
    const sm = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+\.map)/.exec(res.text);
    if (sm && !sm[1].startsWith('data:')) {
      const mapUrl = resolve(sm[1], js);
      try {
        const mapRes = await httpGet(mapUrl, { timeoutMs });
        if (mapRes.status === 200 && /"sources"\s*:/.test(mapRes.text)) {
          sourceMaps++;
          collect(scanText(mapRes.text, mapUrl));
        }
      } catch {
        // ignore
      }
    }
  }
  notes.push(`Scanned ${done.size} JavaScript file(s) and ${inline.length} inline script(s).`);
  if (sourceMaps) {
    findings.push({ id: 'source-maps', severity: 'low', title: `${sourceMaps} source map file(s) are public`, location: finalUrl,
      fix: 'Source maps expose your original source code. Disable them in production builds (Vite: build.sourcemap = false) unless you need them.' });
  }

  const origin = new URL(finalUrl).origin;
  for (const item of EXPOSED_PATHS) {
    try {
      const res = await httpGet(origin + item.path, { timeoutMs, redirect: 'manual' });
      if (res.status === 200 && item.test(res.text)) {
        const envSecrets = item.label.startsWith('.env') ? scanText(res.text, origin + item.path).findings : [];
        findings.push({ id: 'exposed-file', severity: 'critical', title: `${item.label} is publicly downloadable`, location: origin + item.path,
          fix: 'Block dotfiles at your host or CDN, delete the file from the public folder, and rotate every secret it contained.' });
        findings.push(...envSecrets);
      }
    } catch {
      // ignore
    }
  }

  if (supabaseUrls.size) {
    notes.push(`Supabase project detected: ${[...supabaseUrls].join(', ')}`);
    const keys = [...anonKeys, ...pubKeys];
    if (!keys.length) {
      notes.push('No Supabase public key found in the bundles, skipped table checks.');
    } else if (!authorized) {
      notes.push('Supabase table exposure was NOT tested. Re-run with --authorized if you own this store to check every table for open access (read-only, 1 row max, values never printed).');
    } else {
      for (const base of supabaseUrls) {
        log(`Probing Supabase tables at ${base} (read-only)`);
        const r = await probeSupabase(base, keys[0], { timeoutMs });
        findings.push(...r.findings);
        notes.push(`Checked ${r.tablesChecked.length} Supabase table(s) at ${base}.`);
      }
    }
  }
  if (firebaseDbs.size) {
    notes.push(`Firebase Realtime Database detected: ${[...firebaseDbs].join(', ')}`);
    if (authorized) {
      for (const db of firebaseDbs) findings.push(...(await probeFirebaseRtdb(db, { timeoutMs })));
    } else {
      notes.push('Firebase database rules were NOT tested. Re-run with --authorized if you own this store.');
    }
  }

  return { target: finalUrl, mode: 'url', findings: dedupe(findings), notes };
}

export function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const k = `${f.id}|${f.title}|${f.evidence || ''}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
