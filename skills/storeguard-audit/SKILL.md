---
name: storeguard-audit
description: "Security audit for vibe-coded stores and web apps: finds leaked API keys, open Supabase tables, public .env files and weak headers, then fixes them. Use before launch or when asked if an app is safe."
license: MIT
metadata:
  author: Ahmad Zia (https://www.ahmadzia.com)
  version: "0.1.0"
  companion-cli: storeguard
---

# Store security audit

Audit a small online store or web app for the security mistakes AI app builders ship most often, explain each problem in plain language, and fix what can be fixed in the code. Focus first on what hurts a shop: customer data, orders, payments and keys that cost money.

## Ground rules

- Never print a full secret back to the user. Show the first 8 to 10 characters and the last 4 only.
- A leaked secret is not fixed by deleting it from code. It must be rotated (revoked and replaced) in the provider dashboard. Always say this.
- Only run active database tests (`--authorized`) when the user confirms they own the store or have permission. Passive checks of a live URL are fine.
- Do not write to anyone's database. Read-only checks only.

## Step 1: Pick the mode

- The user gave a **URL** of a live store: audit the deployed site (Step 2A).
- The user has a **project folder** open: audit the code (Step 2B). If both are available, do both. The folder audit catches problems before they ship; the URL audit proves what is actually public.

## Step 2A: Live URL audit

If Node.js 18+ is available, run:

```bash
npx vibe-storeguard@latest <url>
```

If the user confirms they own the store, add `--authorized` to also test which Supabase tables and Firebase databases are readable with the public key. Add `--json` if you want to parse the output.

If you cannot run commands, do the checks by hand with whatever fetch or browse tool you have, following [references/manual-checklist.md](references/manual-checklist.md).

## Step 2B: Project folder audit

If Node.js is available, run in the project root:

```bash
npx vibe-storeguard@latest .
```

Then also review by reading code, because a scanner cannot judge intent:

1. **Keys in client code.** Search for secret patterns (`sk-`, `sk_live_`, `sk_test_`, `whsec_`, `service_role`, `sb_secret_`, `shpat_`, `AKIA`, `ghp_`, `-----BEGIN`). Any match in a file that runs in the browser (components, pages, `src/` in a Vite app, anything imported by a client component) is critical.
2. **Public env prefixes.** In `.env*` files, any variable starting with `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` or `GATSBY_` is shipped to every visitor. A secret behind one of these prefixes is a leak even if `.env` is git-ignored.
3. **.gitignore.** Confirm `.env*` is ignored (but `.env.example` may be committed). If a real `.env` was ever committed, the secrets in it must be rotated.
4. **Supabase RLS.** Read `supabase/migrations/*.sql`. Every `create table` in the `public` schema needs `alter table ... enable row level security` plus policies. Treat `using (true)` on tables with customer, order, payment or profile data as a leak.
5. **Server boundaries.** Calls to OpenAI, Anthropic, Stripe (secret key), email providers or Shopify Admin must happen in server code: API routes, server actions, edge functions or Supabase Edge Functions.

## Step 3: Report

Give a short report, most severe first. For each finding: what it is, why it matters for the store in one sentence, and the fix. Use this order of severity:

| Severity | Examples |
|---|---|
| Critical | Readable orders/customers table, service_role or Stripe secret key in the browser, public .env, open Firebase database |
| High | Tables without RLS in migrations, test secret keys exposed, .env not git-ignored, site on plain HTTP |
| Medium | Missing CSP, HSTS or clickjacking protection, unrestricted Google API key, session cookies without flags |
| Low | Missing nosniff or Referrer-Policy, public source maps |

## Step 4: Fix

Fix what is in the code, then tell the user what they must do outside the code.

- **Move secret calls server-side.** Create an API route, server action or edge function that holds the key in a server-only env var, and call it from the client. Never "hide" a key with obfuscation or base64.
- **Enable RLS.** Write a new migration, for example:

  ```sql
  alter table public.orders enable row level security;
  create policy "Customers read own orders" on public.orders
    for select using (auth.uid() = user_id);
  ```

  Product catalogs can be public with `for select using (true)`; customer data never.
- **Rename public env vars** that hold secrets and update the code that reads them.
- **Add security headers** in the host config (`vercel.json`, `netlify.toml`, `_headers`, `next.config.js` headers, or middleware). See [references/headers.md](references/headers.md).
- **Tell the user to rotate** every key that was exposed, with the provider name for each.

After fixing, run the scan again and show the before and after score.

## Limits

This audit covers common high-impact mistakes. It does not replace a penetration test: it does not log in, test business logic such as editing another user's order ID, or review infrastructure. Say so when the store handles payments or sensitive data at scale.
