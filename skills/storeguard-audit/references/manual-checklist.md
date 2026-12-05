# Manual checklist (no shell available)

Use this when you can fetch pages but cannot run `npx vibe-storeguard`.

1. **Fetch the home page HTML.** List every `<script src>` and `<link rel="modulepreload">` on the same domain.
2. **Fetch each JS file** and search for these patterns. Report masked matches only.

   | Pattern | Meaning | Severity |
   |---|---|---|
   | `sk-proj-`, `sk-svcacct-`, `sk-ant-`, `sk-or-v1-` | AI provider secret key | Critical |
   | `sk_live_`, `rk_live_`, `whsec_` | Stripe secret or webhook secret | Critical |
   | `sk_test_` | Stripe test secret | High |
   | JWT whose payload has `"role":"service_role"` | Supabase service role key | Critical |
   | `sb_secret_` | Supabase secret key | Critical |
   | `shpat_`, `shpss_` | Shopify Admin token or app secret | Critical |
   | `AKIA` + 16 chars | AWS access key | High |
   | `ghp_`, `github_pat_` | GitHub token | Critical |
   | `AIza` + 35 chars | Google API key (often public, must be restricted) | Medium |

   To check a JWT role, base64url-decode the middle part (between the two dots).
3. **Look for lazy chunks.** Bundles often reference more files like `assets/Checkout-ab12.js` or `/_next/static/chunks/...`. Fetch those too, especially checkout, cart, admin and account chunks.
4. **Source maps.** If a bundle ends with `//# sourceMappingURL=x.js.map`, fetch the map. If it loads, original source is public; search its `sourcesContent` for the same patterns.
5. **Dotfiles.** Fetch `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD`. Many hosts return the home page for unknown paths, so only flag it if the response really looks like `KEY=value` lines or `ref: refs/heads/...`.
6. **Headers.** Check the response headers of the home page: `content-security-policy`, `strict-transport-security`, `x-frame-options` (or `frame-ancestors` in CSP), `x-content-type-options: nosniff`, `referrer-policy`. Check `set-cookie` for session or cart cookies without `Secure; HttpOnly; SameSite`.
7. **Supabase.** If you find `https://<20 chars>.supabase.co` and a public key, tell the user that table access can only be confirmed with the owner's permission, and give them the command `npx vibe-storeguard <url> --authorized` to run themselves.
