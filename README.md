# storeguard

<!-- badges -->
[![npm](https://img.shields.io/npm/v/vibe-storeguard?color=3a7a4e&label=npm)](https://www.npmjs.com/package/vibe-storeguard) [![CI](https://github.com/MuhammadAhmadZia/storeguard/actions/workflows/ci.yml/badge.svg)](https://github.com/MuhammadAhmadZia/storeguard/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-0d2018)](LICENSE) [![Agent skill](https://img.shields.io/badge/agent%20skill-storeguard--audit-c5dfc9)](skills/storeguard-audit/SKILL.md) [![Guide](https://img.shields.io/badge/guide-ahmadzia.com-3a7a4e)](https://www.ahmadzia.com/tools/storeguard)

**Security scanner for vibe-coded online stores.** One command finds the mistakes AI app builders (Lovable, Bolt, v0, Cursor, Replit, Claude Code) keep shipping: API keys inside JavaScript bundles, Supabase tables anyone can read, public `.env` files, payment secrets in the browser and missing security headers.

```bash
npx vibe-storeguard https://your-store.com
```

> On npm the package is called **vibe-storeguard** (the name `storeguard` is blocked on npm because a package called `store-guard` exists). Installing it gives you both the `vibe-storeguard` and `storeguard` commands.

No install, no signup, no account. Runs on your machine. Your keys never leave it.

## Why this exists

Public scans of AI-built apps keep finding the same problems: Supabase tables with Row Level Security switched off, OpenAI and Stripe keys sitting in `/assets/index-*.js`, and service-role keys shipped to the browser. Generic scanners report these, but none of them think like a store owner. storeguard looks first at what hurts a shop: orders, customers, addresses, payments and the keys that move money.

## What it checks

| Check | Live URL | Local folder |
|---|:-:|:-:|
| Secret keys in JS bundles, lazy chunks and inline scripts (OpenAI, Anthropic, Stripe, Clerk, Paystack, Square, Shopify Admin, Supabase service role and secret keys, Gemini, Perplexity, AWS, GitHub, SendGrid, Notion, Airtable, Groq, Hugging Face and more) | yes | yes |
| Secrets leaked through public source maps | yes | yes |
| Public `.env`, `.env.local`, `.env.production`, `.git` | yes | |
| Supabase tables readable with the public key (opt-in, read-only) | yes | |
| Firebase Realtime Database open to the world (opt-in, read-only) | yes | |
| Supabase migrations that create tables without RLS (critical when also granted to `anon`/`authenticated`) or with `USING (true)` policies | | yes |
| Secrets in `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` env vars | | yes |
| `.env` files missing from `.gitignore` | | yes |
| HTTPS, mixed content, CSP (missing, report-only, or allowing inline scripts), HSTS (missing or short), clickjacking, nosniff, Referrer-Policy | yes | |
| Session and cart cookies without Secure, HttpOnly or SameSite | yes | |

Every finding comes with a plain-English fix. Secret values are always masked in the output.

## Usage

### Scan a live store

```bash
npx vibe-storeguard https://your-store.com
```

### Test your database rules too (only for stores you own)

```bash
npx vibe-storeguard https://your-store.com --authorized
```

With `--authorized`, storeguard uses the public Supabase key it found in your bundles to check which tables answer without a login. It reads at most one row per table, never writes anything, and only prints table and column names, never the data itself.

### Scan your project before you deploy

```bash
cd my-store
npx vibe-storeguard .
```

You can also point it at a build folder such as `./dist` or `./.next`.

### Save a report for a client or teammate

```bash
npx vibe-storeguard https://your-store.com --md storeguard-report.md
```

### Use it in CI

storeguard exits with code `1` when it finds anything at or above `--fail-on` (default `high`), so you can block risky deploys:

```yaml
# .github/workflows/storeguard.yml
name: storeguard
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 20
      - run: npx vibe-storeguard@latest . --fail-on high
```

### Options

| Option | What it does |
|---|---|
| `--authorized` | Run the read-only database access tests. Only use on stores you own or may test. |
| `--json` | Machine-readable output |
| `--md <file>` | Also write a Markdown report |
| `--fail-on <level>` | `critical`, `high`, `medium` or `low`. Default `high` |
| `--max-scripts <n>` | Max JS files to download from a live site. Default `60` |

### Use it from code

```js
import { scanUrl, scanDir, summarize } from 'storeguard';

const result = await scanUrl('https://your-store.com');
console.log(summarize(result.findings)); // { counts, score, grade }
```

## Use it with your AI coding agent

There is a matching agent skill, **storeguard-audit**, that teaches Claude, ChatGPT, Codex, Cursor and other agents to run this audit and fix what it finds. See the `skills/storeguard-audit` folder in the repository, or install it with:

```bash
npx skills add MuhammadAhmadZia/storeguard --skill storeguard-audit
```

## FAQ

**Is the Supabase anon key a secret?** No. It is meant to be public. It only becomes dangerous when a table has no Row Level Security, because then that public key can read the table. That is exactly what `--authorized` tests.

**Is a Google `AIza...` key a leak?** Not always. Firebase and Maps keys are public by design, so storeguard marks them medium and reminds you to restrict them by referrer and API. A key used for Gemini is different: anyone can copy it and call the API from their own server, where referrer limits do not apply, so storeguard marks it high when the code around it calls Gemini.

**What changed with Supabase in 2026?** Three things storeguard now accounts for. Since 8 April 2026 hosted projects no longer show the table list (OpenAPI spec) to the public key, so the `--authorized` probe tries the table names AI builders usually generate. New tables in `public` are no longer exposed to the Data API without an explicit `grant` (new projects from 30 May, all projects from 30 October 2026), so a table without RLS that is also granted to `anon` or `authenticated` is critical. And the legacy `anon` and `service_role` JWT keys are being retired by the end of 2026 in favour of `sb_publishable_` and `sb_secret_` keys; both kinds are recognised.

**Why does it skip Row Level Security for my Prisma or Drizzle project?** RLS matters when the database is reachable from the browser through Supabase's Data API. Plain Postgres behind your own server does not expose tables that way, so the check only runs where storeguard sees Supabase (a `supabase/` folder, the Supabase client or its config).

**Does storeguard send my code anywhere?** No. Folder scans are fully offline. URL scans only talk to the site you are scanning.

**Is it legal to scan any site?** Passive checks read what any browser already downloads. The `--authorized` database tests go further, so only run them on stores you own or have written permission to test.

## Accuracy

The tests cover every rule with planted keys built at runtime (the repository holds no real-looking secrets) and a local fake store for the URL scan. On 4 Dec 2026 I also ran the folder scan on five public AI app repositories (vercel/chatbot, mckaywrigley/chatbot-ui, Shopify/shop-chat-agent, run-llama/create-llama, openai/openai-realtime-agents). Every serious result of the first run was a false alarm: Row Level Security warnings on all tables of two projects that use Drizzle or Prisma without Supabase, and the Supabase CLI's public demo key reported as a critical leak. Both were fixed; the rerun reports only the demo key, as information.

## Sustainable Development Goals

This tool supports **SDG target 9.1**: reliable, resilient and affordable infrastructure. Small online stores are now built in an afternoon with AI tools, and the same few mistakes (keys in the browser, open database tables, missing headers) put their customers' data and payments at risk. A free check that a non-expert can run in one command, with a plain fix for each problem, makes that new layer of commerce more resilient where it is weakest. It also supports **target 16.10** (protect fundamental freedoms) indirectly: privacy is one of those freedoms, and the checks keep customers' personal data from being exposed.

## Limits

storeguard catches the common, high-impact mistakes. It is not a penetration test. It does not log in, test business logic (for example changing someone else's order by editing an ID), or check server code you have not deployed. For a full review, see [ahmadzia.com](https://www.ahmadzia.com).

## About

Built by [Ahmad Zia](https://www.ahmadzia.com), an AI and e-commerce consultant and green ML researcher. Part of a set of free tools for building online stores that are secure, fast and light on energy.

MIT licensed.

<!-- ahmadzia-links -->
## Guide, help and author

- **Full guide with examples and FAQs:** [www.ahmadzia.com/tools/storeguard](https://www.ahmadzia.com/tools/storeguard)
- **Background reading:** [Agent skills explained: SKILL.md, Claude skills vs MCP](https://www.ahmadzia.com/blog/agent-skills-explained-ecommerce)
- **All 30 free tools and agent skills:** [ahmadzia.com/tools](https://www.ahmadzia.com/tools) · [ahmadzia.com/skills](https://www.ahmadzia.com/skills)
- **Want it set up, fixed or tuned for your store?** [Book a free call](https://www.ahmadzia.com/contact)

Built by **[Ahmad Zia](https://www.ahmadzia.com)** (Muhammad Ahmad Zia), an AI consultant for ecommerce since 2020 and green AI researcher at the University of Lahore. [Research](https://www.ahmadzia.com/research) · [Google Scholar](https://scholar.google.com/citations?user=sqjdX2EAAAAJ&hl=en) · [ORCID](https://orcid.org/0000-0002-3208-6246) · [LinkedIn](https://www.linkedin.com/in/muhammad-ahmadzia/) · [GitHub](https://github.com/MuhammadAhmadZia)
<!-- /ahmadzia-links -->

## More AI and store security tools

- [shopbot-shield](https://github.com/MuhammadAhmadZia/shopbot-shield): Prompt injection protection for ecommerce chatbots and AI shopping assistants
- [model-file-guard](https://github.com/MuhammadAhmadZia/model-file-guard): Scan pickle, PyTorch, joblib and other ML model files for hidden code before you load them
- [llm-store-review](https://github.com/MuhammadAhmadZia/llm-store-review): Security review of AI chatbots and agents in your code, mapped to the OWASP LLM Top 10 2026
- [rag-content-guard](https://github.com/MuhammadAhmadZia/rag-content-guard): Find hidden instructions and poisoned documents before they reach your RAG index or AI agent
- [payguard-check](https://github.com/MuhammadAhmadZia/payguard-check): Find payment security mistakes that give away free orders

All 30 tools and agent skills: [github.com/MuhammadAhmadZia](https://github.com/MuhammadAhmadZia) · [ahmadzia.com/tools](https://www.ahmadzia.com/tools)
