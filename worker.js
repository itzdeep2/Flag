const enc = new TextEncoder();
const ttl = 28800;
const cookie = '__Host-flag_session';
const reply = (body,status=200,headers={}) => new Response(body,{status,headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store',...headers}});
const hex = bytes => Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
async function key(secret){return crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);}
async function sign(value,secret){return hex(await crypto.subtle.sign('HMAC',await key(secret),enc.encode(value)));}
async function verify(value,sig,secret){if(!/^[a-f0-9]{64}$/.test(sig))return false;return crypto.subtle.verify('HMAC',await key(secret),Uint8Array.from(sig.match(/../g),x=>parseInt(x,16)),enc.encode(value));}
async function valid(req,env){if(!env.SESSION_SECRET||!env.ADMIN_PASSWORD)return false;const token=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookie+'='))?.slice(cookie.length+1)||'';const m=token.match(/^(\d{10})\.([a-f0-9]{32})\.([a-f0-9]{64})$/);if(!m)return false;const age=Math.floor(Date.now()/1000)-Number(m[1]);return age>=0&&age<ttl&&await verify(m[1]+'.'+m[2],m[3],env.SESSION_SECRET);}
const setCookie=(value,age)=>`${cookie}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${age}`;
export default {async fetch(req,env){
 const url=new URL(req.url);let path;try{path=decodeURIComponent(url.pathname);}catch{return reply('Bad request',400);}
 if(path==='/api/login'||path==='/api/logout'){
  if(req.method!=='POST')return reply('Method not allowed',405);
  if(req.headers.get('Origin')!==url.origin)return reply('Forbidden',403);
  if(path==='/api/logout')return reply('Logged out',200,{'Set-Cookie':setCookie('',0)});
  if(!env.ADMIN_PASSWORD||!env.SESSION_SECRET||env.SESSION_SECRET.length<32)return reply('Organizer authentication is not configured.',503);
  let body;try{const raw=await req.text();if(raw.length>2048)return reply('Request too large',413);body=JSON.parse(raw);}catch{return reply('Invalid request',400);}
  if(typeof body?.password!=='string'||body.password.length>256||!await verify(body.password,await sign(env.ADMIN_PASSWORD,env.SESSION_SECRET),env.SESSION_SECRET))return reply('Invalid access key.',401);
  const value=Math.floor(Date.now()/1000)+'.'+hex(crypto.getRandomValues(new Uint8Array(16)));
  return reply('ok',200,{'Set-Cookie':setCookie(value+'.'+await sign(value,env.SESSION_SECRET),ttl)});
 }
 if(req.method!=='GET'&&req.method!=='HEAD')return reply('Method not allowed',405);
 if(['/organizer','/organizer/','/organizer/index','/organizer/index.html'].includes(path)){
  if(!await valid(req,env))return new Response(null,{status:302,headers:{Location:'/organizer-login.html','Cache-Control':'no-store'}});
  const r=await env.ASSETS.fetch(new Request(new URL('/organizer/',url),req));const h=new Headers(r.headers);h.set('Cache-Control','private, no-store');return new Response(r.body,{status:r.status,headers:h});
 }
 if(path==='/'||path==='/index.html'||path==='/index'||path==='/organizer-login.html'||path==='/organizer-login'||path==='/style.css'||path==='/script.js'||path==='/assets/hackclub-flag.png')return env.ASSETS.fetch(req);
 return reply('Not found',404);
}};
