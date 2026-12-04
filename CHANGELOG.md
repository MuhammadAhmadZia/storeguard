# Changelog

## 0.1.0 (unreleased)

- First release.
- Live URL scan: secrets in bundles, chunks, inline scripts and source maps; exposed .env and .git; security headers; cookie flags; HTTPS and mixed content.
- Opt-in `--authorized` read-only probes for Supabase tables and Firebase Realtime Database.
- Folder scan: secrets, public env prefixes, .gitignore coverage, Supabase migrations without RLS or with USING (true).
- Text, JSON and Markdown output. CI-friendly exit codes.
- Re-check (4 Dec 2026): key formats cross-checked with gitleaks; added Perplexity, Square, Notion, Linear, Airtable, Cloudflare Origin CA and Stripe `sk_prod_`; `sk_live_` keys named as Clerk or Paystack from the surrounding code; Gemini keys raised to high.
- Supabase 2026 changes: schema list no longer public (probe falls back to likely table names), new tables need explicit grants (tables granted to anon/authenticated without RLS are critical), demo CLI keys reported as info. RLS check only runs for Supabase projects.
- Headers: short HSTS max-age, report-only CSP, CSP that allows inline scripts (with the PCI DSS 4.0 6.4.3 / 11.6.1 note); cookie attributes parsed so a value containing "secure" is not mistaken for the flag.
