import http from 'node:http';

// Fake secrets are built at runtime so this repo never contains strings that
// look like real keys (keeps GitHub push protection and scanners quiet).
export const FAKE = {
  openai: 'sk-' + 'proj-' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6',
  stripeLive: 'sk' + '_live_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8',
  supabaseUrl: 'https://' + 'abcdefghijklmnopqrst' + '.supabase.co',
  anonJwt: jwt({ iss: 'supabase', role: 'anon', ref: 'abcdefghijklmnopqrst' }),
  serviceJwt: jwt({ iss: 'supabase', role: 'service_role', ref: 'abcdefghijklmnopqrst' }),
};

export function jwt(payload) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.${'s'.repeat(43)}`;
}

/** Start a server from a map of path -> {status, headers, body} or function(req) */
export function serve(routes) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const path = req.url.split('?')[0];
      let route = routes[req.url] || routes[path];
      if (typeof route === 'function') route = route(req);
      if (!route) route = routes['*'] || { status: 404, body: 'not found' };
      res.writeHead(route.status || 200, route.headers || { 'content-type': 'text/html' });
      res.end(route.body || '');
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) });
    });
  });
}
