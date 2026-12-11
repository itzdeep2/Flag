export async function onRequestPost() {
  return new Response('ok', { headers: { 'Set-Cookie': 'ctf_admin=; HttpOnly; Secure; SameSite=Strict; Path=/organizer; Max-Age=0', 'Cache-Control': 'no-store' } });
}
