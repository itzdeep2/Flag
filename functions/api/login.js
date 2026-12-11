const encoder = new TextEncoder();
async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(signature))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
export async function onRequestPost({ request, env }) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) return new Response('Organizer login is not configured.', { status: 503 });
  let body; try { body = await request.json(); } catch { return new Response('Bad request.', { status: 400 }); }
  if (typeof body.password !== 'string' || body.password.length > 200 || body.password !== env.ADMIN_PASSWORD) return new Response('Invalid access key.', { status: 401 });
  const issued = Date.now().toString();
  const token = issued + '.' + await sign(issued, env.SESSION_SECRET);
  return new Response('ok', { headers: { 'Set-Cookie': `ctf_admin=${token}; HttpOnly; Secure; SameSite=Strict; Path=/organizer; Max-Age=28800`, 'Cache-Control': 'no-store' } });
}
