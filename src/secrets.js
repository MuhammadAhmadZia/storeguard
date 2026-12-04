// Secret patterns. Each rule has an id, a human label, a severity and a regex.
// Severities: critical > high > medium > low > info.
// Keep patterns specific to avoid false positives. Values are always masked in reports.

export const SECRET_RULES = [
  { id: 'private-key', label: 'Private key block', severity: 'critical', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { id: 'stripe-secret-live', label: 'Stripe live secret key', severity: 'critical', re: /\b[sr]k_(?:live|prod)_[A-Za-z0-9]{20,}\b/g },
  { id: 'stripe-secret-test', label: 'Stripe test secret key', severity: 'high', re: /\b[sr]k_test_[A-Za-z0-9]{20,}\b/g },
  { id: 'stripe-webhook-secret', label: 'Stripe webhook signing secret', severity: 'critical', re: /\bwhsec_[A-Za-z0-9]{24,}\b/g },
  { id: 'anthropic', label: 'Anthropic API key', severity: 'critical', re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}/g },
  { id: 'openrouter', label: 'OpenRouter API key', severity: 'critical', re: /\bsk-or-v1-[a-f0-9]{48,}\b/g },
  { id: 'openai-project', label: 'OpenAI API key', severity: 'critical', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-legacy', label: 'OpenAI API key (legacy format)', severity: 'critical', re: /\bsk-[A-Za-z0-9]{48}\b/g },
  { id: 'groq', label: 'Groq API key', severity: 'high', re: /\bgsk_[A-Za-z0-9]{48,}\b/g },
  { id: 'huggingface', label: 'Hugging Face token', severity: 'high', re: /\bhf_[A-Za-z0-9]{34,}\b/g },
  { id: 'replicate', label: 'Replicate API token', severity: 'high', re: /\br8_[A-Za-z0-9]{37}\b/g },
  { id: 'supabase-secret', label: 'Supabase secret API key', severity: 'critical', re: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g },
  { id: 'shopify-admin', label: 'Shopify Admin API access token', severity: 'critical', re: /\bshp(?:at|ca|pa)_[a-fA-F0-9]{32}\b/g },
  { id: 'shopify-shared-secret', label: 'Shopify app shared secret', severity: 'critical', re: /\bshpss_[a-fA-F0-9]{32}\b/g },
  { id: 'aws-access-key', label: 'AWS access key ID', severity: 'high', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', severity: 'critical', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { id: 'slack-token', label: 'Slack token', severity: 'high', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g },
  { id: 'sendgrid', label: 'SendGrid API key', severity: 'high', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { id: 'mailgun', label: 'Mailgun API key', severity: 'high', re: /\bkey-[0-9a-f]{32}\b/g },
  { id: 'google-api-key', label: 'Google API key (check it is restricted)', severity: 'medium', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  // Patterns cross-checked against the gitleaks default rules (December 2026).
  { id: 'perplexity', label: 'Perplexity API key', severity: 'high', re: /\bpplx-[A-Za-z0-9]{48}\b/g },
  { id: 'square', label: 'Square access token', severity: 'critical', re: /\b(?:EAAA|sq0atp-)[\w-]{22,60}\b/g },
  { id: 'notion', label: 'Notion API token', severity: 'high', re: /\bntn_[0-9]{11}[A-Za-z0-9]{35}\b/g },
  { id: 'linear', label: 'Linear API key', severity: 'high', re: /\blin_api_[A-Za-z0-9]{40}\b/g },
  { id: 'airtable', label: 'Airtable personal access token', severity: 'high', re: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/g },
  { id: 'cloudflare-origin-ca', label: 'Cloudflare Origin CA key', severity: 'high', re: /\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b/g },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SUPABASE_URL_RE = /https:\/\/[a-z0-9]{20}\.supabase\.co\b/g;
const SUPABASE_PUBLISHABLE_RE = /\bsb_publishable_[A-Za-z0-9_-]{20,}\b/g;
const FIREBASE_DB_RE = /https:\/\/[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)\b/g;

export function mask(value) {
  if (!value) return '';
  if (value.length <= 14) return value.slice(0, 4) + '…';
  return value.slice(0, 10) + '…' + value.slice(-4);
}

export function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1];
    const json = Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return JSON.parse(json);
  } catch {
    return null;
  }
}

/**
 * Scan a text blob for secrets.
 * Returns { findings, supabase: {urls, anonKeys, publishableKeys}, firebaseDbUrls }
 */
export function scanText(text, source) {
  const findings = [];
  const seen = new Set();
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text)) !== null) {
      const key = rule.id + m[0];
      if (seen.has(key)) continue;
      seen.add(key);
      const near = text.slice(Math.max(0, m.index - 300), m.index + m[0].length + 300);
      let { label, severity } = rule;
      let id = rule.id;
      // sk_live_ is also used by Clerk and Paystack: name the service when the code around it says which.
      if (rule.id.startsWith('stripe-secret')) {
        if (/clerk/i.test(near)) label = label.replace('Stripe', 'Clerk');
        else if (/paystack/i.test(near)) label = label.replace('Stripe', 'Paystack');
        else if (!/stripe/i.test(near)) label = label.replace('Stripe', 'Stripe (or another service using this prefix, such as Clerk or Paystack)');
      }
      // A Gemini key in the browser is not like a Maps key: referrer limits do not stop server-side abuse.
      if (rule.id === 'google-api-key' && /generativelanguage|gemini|GoogleGenerativeAI|GoogleGenAI|@google\/genai|@google\/generative-ai/i.test(near)) {
        id = 'gemini-api-key'; label = 'Gemini API key'; severity = 'high';
      }
      findings.push({
        id,
        severity,
        title: `${label} found in ${describeSource(source)}`,
        evidence: mask(m[0]),
        location: source,
        fix: fixFor(id),
      });
    }
  }

  const anonKeys = new Set();
  JWT_RE.lastIndex = 0;
  let j;
  while ((j = JWT_RE.exec(text)) !== null) {
    const payload = decodeJwtPayload(j[0]);
    if (!payload) continue;
    if (payload.role === 'service_role') {
      const key = 'service' + j[0];
      if (seen.has(key)) continue;
      seen.add(key);
      // The Supabase CLI ships the same demo keys to everyone for local development (iss "supabase-demo").
      const demo = payload.iss === 'supabase-demo';
      findings.push({
        id: demo ? 'supabase-demo-key' : 'supabase-service-role',
        severity: demo ? 'info' : 'critical',
        title: demo ? `Supabase local-development demo service_role key in ${describeSource(source)}` : `Supabase service_role key found in ${describeSource(source)}`,
        evidence: mask(j[0]),
        location: source,
        fix: fixFor(demo ? 'supabase-demo-key' : 'supabase-service-role'),
      });
    } else if (payload.role === 'anon' && payload.iss === 'supabase') {
      anonKeys.add(j[0]);
    }
  }

  const urls = new Set(text.match(SUPABASE_URL_RE) || []);
  const publishableKeys = new Set(text.match(SUPABASE_PUBLISHABLE_RE) || []);
  const firebaseDbUrls = new Set(text.match(FIREBASE_DB_RE) || []);

  return {
    findings,
    supabase: { urls: [...urls], anonKeys: [...anonKeys], publishableKeys: [...publishableKeys] },
    firebaseDbUrls: [...firebaseDbUrls],
  };
}

function describeSource(source) {
  if (!source) return 'content';
  return source.length > 90 ? '…' + source.slice(-87) : source;
}

export function fixFor(id) {
  const fixes = {
    'private-key': 'Remove the key from client code, rotate it, and keep it only on the server.',
    'stripe-secret-live': 'Rotate this key in the Stripe dashboard now. Secret keys must only live on your server or in edge functions. The browser only needs the pk_live_ publishable key.',
    'stripe-secret-test': 'Rotate the key and move it to server-side environment variables. Test keys still expose your Stripe account data.',
    'stripe-webhook-secret': 'Rotate the webhook signing secret and keep it on the server only. Anyone holding it can forge payment events.',
    'anthropic': 'Revoke the key in the Anthropic console and call the API from a server or edge function instead.',
    'openrouter': 'Revoke the key and proxy model calls through your backend.',
    'openai-project': 'Revoke the key in the OpenAI dashboard and call the API from a server or edge function. Anyone can burn your credits with it.',
    'openai-legacy': 'Revoke the key and move API calls server-side.',
    'groq': 'Revoke the key and proxy requests through your backend.',
    'huggingface': 'Revoke the token and move inference calls server-side.',
    'replicate': 'Revoke the token and move calls server-side.',
    'supabase-secret': 'Rotate the secret key in Supabase settings. Only sb_publishable_ keys belong in the browser.',
    'supabase-service-role': 'Rotate the JWT secret / service_role key immediately. This key bypasses every Row Level Security policy and gives full read and write access to your database. Supabase is retiring the legacy JWT keys by the end of 2026: move to sb_publishable_ (browser) and sb_secret_ (server only) keys while you rotate.',
    'shopify-admin': 'Rotate the Admin API token and only use it from your server. It can read and change orders, customers and products.',
    'shopify-shared-secret': 'Rotate the app secret and keep it server-side.',
    'aws-access-key': 'Deactivate the key in IAM and use short-lived credentials on the server.',
    'github-token': 'Revoke the token in GitHub settings.',
    'slack-token': 'Revoke the token in your Slack app settings.',
    'sendgrid': 'Revoke the key and send email from your backend.',
    'mailgun': 'Rotate the key and send email from your backend.',
    'google-api-key': 'If this is a Firebase or Maps key it can be public, but restrict it by HTTP referrer and API in Google Cloud Console so others cannot run up your bill.',
    'gemini-api-key': 'Move Gemini calls to your server and rotate this key. Referrer restrictions do not help: anyone can copy the key and call the API from their own server, using your quota (and, without billing, Google\'s free-tier data terms apply to whatever they send).',
    'supabase-demo-key': 'This is the public demo key every Supabase CLI install uses locally, so it is not a leak. Make sure production uses its own project keys and never this one.',
    'perplexity': 'Revoke the key and call Perplexity from your server.',
    'square': 'Revoke the token in the Square Developer Dashboard. It can take payments and read customer data; keep it server-side.',
    'notion': 'Revoke the integration token in Notion and use it only on the server.',
    'linear': 'Revoke the key in Linear settings.',
    'airtable': 'Revoke the token in Airtable and keep it server-side; it can read and change your bases.',
    'cloudflare-origin-ca': 'Revoke the Origin CA key in the Cloudflare dashboard.',
  };
  return fixes[id] || 'Rotate the secret and move it to server-side configuration.';
}
