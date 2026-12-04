export const USER_AGENT = 'storeguard/0.1 (+https://www.ahmadzia.com/tools/storeguard)';
const MAX_BYTES = 6 * 1024 * 1024;

/** GET a URL and return { status, headers, text, url }. Body is capped at 6 MB. */
export async function httpGet(url, { headers = {}, timeoutMs = 15000, redirect = 'follow' } = {}) {
  const res = await fetch(url, {
    headers: { 'user-agent': USER_AGENT, ...headers },
    redirect,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const reader = res.body ? res.body.getReader() : null;
  const chunks = [];
  let total = 0;
  if (reader) {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_BYTES) {
        await reader.cancel();
        break;
      }
      chunks.push(value);
    }
  }
  const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
  return { status: res.status, headers: res.headers, text, url: res.url || url };
}
