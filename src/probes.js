// Active, read-only probes. Only run with explicit authorization (--authorized).
// They never write data and never print row values, only table and column names.

import { httpGet } from './http.js';

// Since 8 April 2026 Supabase no longer returns the table list (OpenAPI spec) to anon or publishable keys,
// so for hosted projects the probe tries the table names AI builders most often generate.
export const SENSITIVE_TABLES = [
  'orders', 'order_items', 'customers', 'users', 'profiles', 'accounts', 'payments',
  'transactions', 'invoices', 'addresses', 'shipping_addresses', 'carts', 'cart_items', 'subscriptions',
  'checkouts', 'refunds', 'returns', 'messages', 'chats', 'conversations', 'leads', 'contacts', 'newsletter_subscribers',
  'reviews', 'coupons', 'discounts', 'gift_cards', 'wishlists', 'admins', 'admin_users', 'user_roles', 'api_keys',
  'secrets', 'settings', 'store_settings', 'notifications', 'support_tickets', 'bookings', 'appointments', 'waitlist',
];

const SENSITIVE_RE = /(order|customer|user|profile|account|payment|transaction|invoice|address|cart|subscri|checkout|refund|message|lead|contact|coupon|discount|admin|key|secret|token|credential|billing|card)/i;

/**
 * Probe a Supabase project with a public (anon or publishable) key.
 * Lists tables from the PostgREST OpenAPI document if exposed, else tries common e-commerce table names.
 */
export async function probeSupabase(baseUrl, key, { timeoutMs = 10000, maxTables = 40 } = {}) {
  const findings = [];
  const headers = { apikey: key };
  if (key.startsWith('eyJ')) headers.Authorization = `Bearer ${key}`;

  let tables = [];
  let openApiExposed = false;
  let schemaForbidden = false;
  try {
    const res = await httpGet(`${baseUrl}/rest/v1/`, { headers, timeoutMs });
    if (res.status === 401 || res.status === 403) schemaForbidden = /schema is forbidden|secret API key/i.test(res.text);
    if (res.status === 200) {
      const doc = JSON.parse(res.text);
      tables = Object.keys(doc.paths || {})
        .filter((p) => p !== '/' && !p.startsWith('/rpc/'))
        .map((p) => p.replace(/^\//, ''));
      if (tables.length) openApiExposed = true;
    }
  } catch {
    // ignore, fall back to guessing
  }
  if (openApiExposed) {
    findings.push({
      id: 'supabase-schema-exposed',
      severity: 'low',
      title: `Supabase API schema lists ${tables.length} tables to anyone with the public key`,
      evidence: tables.slice(0, 15).join(', ') + (tables.length > 15 ? ', …' : ''),
      location: baseUrl,
      fix: 'Not a leak by itself, but it hands attackers a map. Hosted Supabase stopped serving this to public keys on 8 April 2026, so this is probably a self-hosted or older setup: restrict it, and make sure every table has RLS enabled.',
    });
  } else {
    tables = [...SENSITIVE_TABLES];
  }

  const checked = [];
  for (const table of tables.slice(0, maxTables)) {
    try {
      const res = await httpGet(`${baseUrl}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`, { headers, timeoutMs });
      if (res.status !== 200) continue;
      let rows;
      try { rows = JSON.parse(res.text); } catch { continue; }
      checked.push(table);
      if (Array.isArray(rows) && rows.length > 0) {
        const columns = Object.keys(rows[0]);
        const sensitive = SENSITIVE_RE.test(table) || columns.some((c) => /(email|phone|address|password|card|token|secret|iban|ssn|cnic|dob)/i.test(c));
        findings.push({
          id: 'supabase-table-readable',
          severity: sensitive ? 'critical' : 'high',
          title: `Supabase table "${table}" is readable by anyone with the public key`,
          evidence: `columns: ${columns.slice(0, 12).join(', ')}${columns.length > 12 ? ', …' : ''}`,
          location: `${baseUrl}/rest/v1/${table}`,
          fix: `Run: alter table public."${table}" enable row level security; then add policies that only let users read their own rows (for example using auth.uid() = user_id). Never use "using (true)" on tables with customer data.`,
        });
      }
    } catch {
      // network errors are ignored per table
    }
  }
  return { findings, tablesChecked: checked, openApiExposed, schemaForbidden };
}

/** Probe a Firebase Realtime Database root for public read access. */
export async function probeFirebaseRtdb(dbUrl, { timeoutMs = 10000 } = {}) {
  try {
    const res = await httpGet(`${dbUrl}/.json?shallow=true`, { timeoutMs });
    if (res.status === 200 && res.text && res.text.trim() !== 'null') {
      let keys = [];
      try { keys = Object.keys(JSON.parse(res.text) || {}); } catch { /* ignore */ }
      return [{
        id: 'firebase-rtdb-public',
        severity: 'critical',
        title: 'Firebase Realtime Database is publicly readable',
        evidence: keys.length ? `top-level keys: ${keys.slice(0, 10).join(', ')}` : 'root returned data',
        location: dbUrl,
        fix: 'Set database rules so ".read" and ".write" require auth, for example "auth != null" plus per-user checks.',
      }];
    }
  } catch {
    // ignore
  }
  return [];
}
