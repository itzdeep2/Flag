const encoder = new TextEncoder();
async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(signature))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
export async function onRequest({ request, env, next }) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/(?:^|;\s*)ctf_admin=([^;]+)/);
  if (match && env.SESSION_SECRET) {
    const [issued, signature] = match[1].split('.');
    const age = Date.now() - Number(issued);
    if (/^\d+$/.test(issued || '') && age >= 0 && age < 8 * 60 * 60 * 1000 && signature === await sign(issued, env.SESSION_SECRET)) return next();
  }
  return Response.redirect(new URL('/organizer-login.html', request.url), 302);
}
