import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import assert from 'node:assert/strict';
import worker from '../worker.js';

if(!globalThis.crypto)globalThis.crypto=webcrypto;
const sql=new DatabaseSync(':memory:');
sql.exec(readFileSync(new URL('../migrations/0001_init.sql',import.meta.url),'utf8'));
function statement(query,values=[]){return {
 bind(...args){return statement(query,args)},
 all(){return Promise.resolve({results:sql.prepare(query).all(...values)})},
 first(){return Promise.resolve(sql.prepare(query).get(...values))},
 run(){const r=sql.prepare(query).run(...values);return Promise.resolve({meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}})},
 _run(){return sql.prepare(query).run(...values)}
}}
const DB={prepare(q){return statement(q)},async batch(ss){sql.exec('BEGIN');try{const results=ss.map(s=>{const r=s._run();return {meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}}});sql.exec('COMMIT');return results}catch(e){sql.exec('ROLLBACK');throw e}}};
const env={DB,HCA_CLIENT_ID:'test-client',HCA_CLIENT_SECRET:'test-secret',ADMIN_EMAILS:'admin@example.org',REVIEW_COINS:'25',ASSETS:{fetch:async req=>new Response('static '+new URL(req.url).pathname)},SITE_URL:'https://flag.example.org'};
// Simulate an existing reviewer grant and confirm the migration preserves it.
sql.prepare('INSERT INTO staff(slack_id,team_id,display_name,role) VALUES(?,?,?,?)').run('U87654321','T12345678','Reviewer','reviewer');
sql.exec(readFileSync(new URL('../migrations/0002_hackclub_auth.sql',import.meta.url),'utf8'));
const providerUsers={admin:{sub:'ident!admin',email:'ADMIN@example.org',email_verified:true,name:'Main admin'},reviewer:{sub:'ident!reviewer',email:'review@example.org',email_verified:true,slack_id:'U87654321',name:'Reviewer'},normal:{sub:'ident!normal',email:'normal@example.org',email_verified:true,name:'Normal user'},unverified:{sub:'ident!unverified',email:'admin@example.org',email_verified:false,name:'Unverified email'}};
// Only provider requests are mocked; the real Worker route and database code runs.
globalThis.fetch=async (url,opts)=>{
 if(url==='https://auth.hackclub.com/oauth/token'){assert.equal(opts.body.get('client_secret'),'test-secret');assert.equal(opts.body.get('redirect_uri'),'https://flag.example.org/auth/hackclub/callback');return Response.json({access_token:opts.body.get('code')})}
 if(url==='https://auth.hackclub.com/oauth/userinfo'){const who=providerUsers[opts.headers.authorization.replace('Bearer ','')];return who?Response.json(who):new Response('no', {status:401})}
 throw Error('unexpected provider request '+url);
};
async function login(who,next=''){
 const start=await worker.fetch(new Request(env.SITE_URL+'/auth/hackclub/start'+(next?'?next='+next:'')),env);
 assert.equal(start.status,302);const authorize=new URL(start.headers.get('location'));assert.equal(authorize.origin,'https://auth.hackclub.com');
 const state=authorize.searchParams.get('state');const stateCookie=start.headers.get('set-cookie').split(';')[0];
 const resp=await worker.fetch(new Request(env.SITE_URL+'/auth/hackclub/callback?code='+who+'&state='+state,{headers:{cookie:stateCookie}}),env);
 assert.equal(resp.status,302);const token=resp.headers.getSetCookie().find(v=>v.startsWith('__Host-flag_hca_session='))?.split(';')[0];assert.ok(token);return {token,location:resp.headers.get('location')};
}
async function hit(path,who,body,method=body===undefined?'GET':'POST'){
 const headers={cookie:who||'',origin:env.SITE_URL};
 if(body!==undefined)headers['content-type']='application/json';
 const req=new Request(env.SITE_URL+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
 const r=await worker.fetch(req,env);const data=await r.json().catch(()=>({}));return {status:r.status,location:r.headers.get('location'),...data};
}
const a=await login('admin','/admin'), b=await login('reviewer','/reviewer'), c=await login('normal','/admin'), u=await login('unverified','/admin');
const admin=a.token,reviewer=b.token,normal=c.token;
assert.equal(a.location,'/admin');assert.equal(b.location,'/reviewer');assert.equal(c.location,'/');assert.equal(u.location,'/');
assert.equal((await hit('/api/me',admin)).staff.role,'admin');
assert.equal((await hit('/staff/admin/',reviewer)).location,'/');
assert.equal((await hit('/admin',admin)).status,200);
assert.equal((await hit('/reviewer',admin)).status,200);
assert.equal((await hit('/reviewer',reviewer)).status,200);
assert.equal((await hit('/admin',normal)).location,'/');
assert.equal((await hit('/reviewer',normal)).location,'/');
assert.equal((await hit('/api/projects',normal)).status,403);
assert.equal((await hit('/api/projects',null)).status,401);
assert.equal((await hit('/admin',null)).location,'/auth/hackclub/start?next=/admin');
assert.equal((await hit('/staff/admin/index.html',normal)).location,'/');
assert.equal((await hit('/staff%2Fadmin/index.html',normal)).status,404);
assert.equal((await hit('/api/hackers',reviewer)).status,403);
assert.equal((await hit('/api/projects',reviewer)).status,200);
assert.equal((await hit('/api/staff',admin,{identifier:'NORMAL@EXAMPLE.ORG',role:'reviewer',active:true})).ok,true);
assert.equal((await hit('/api/me',normal)).staff.role,'reviewer');
assert.equal((await hit('/api/staff',admin,{identifier:'normal@example.org',role:'reviewer',active:false})).ok,true);
assert.equal((await hit('/api/me',normal)).status,403);
assert.equal((await hit('/reviewer',normal)).location,'/');
assert.equal((await hit('/api/staff',reviewer,{identifier:'review@example.org',role:'admin',active:true})).status,403);
assert.equal((await hit('/api/staff',admin,{identifier:'U87654321',role:'reviewer',active:false})).ok,true);
assert.equal((await hit('/api/projects',reviewer)).status,403);
assert.equal((await hit('/api/staff',admin,{identifier:'U87654321',role:'reviewer',active:true})).ok,true);
assert.equal((await hit('/api/projects',reviewer)).status,200);
assert.equal((await hit('/api/staff',admin,{identifier:'review@example.org',role:'admin',active:true})).ok,true);
assert.equal((await hit('/admin',reviewer)).status,200);
assert.equal((await hit('/api/staff',admin,{identifier:'review@example.org',role:'admin',active:false})).ok,true);
assert.equal((await hit('/admin',reviewer)).location,'/');
const wrong=await worker.fetch(new Request(env.SITE_URL+'/auth/hackclub/callback?code=admin&state=invalid'),env);assert.equal(wrong.headers.get('location'),'/staff/login.html?error=authorization_cancelled_or_expired');
assert.equal((await hit('/api/login',null,{})).status,410);
console.log('PASS: mocked Hack Club Auth callback, verified email / Slack ID, bootstrap, grants, revocation, direct routes, denied API, legacy login disabled');
let r=await hit('/api/hackers',admin,{handle:'test_hacker',display_name:'Demo maker'});assert.equal(r.ok,true);const h=r.id;
r=await hit('/api/projects',admin,{hacker_id:h,title:'Demo cryptography puzzle',description:'A test project',category:'crypto',repository_url:'https://example.org/code',demo_url:'https://example.org/demo'});assert.equal(r.ok,true);const p=r.id;
assert.equal((await hit(`/api/projects/${p}/claim`,reviewer,{})).ok,true);
assert.equal((await hit(`/api/projects/${p}/decide`,reviewer,{verdict:'approved',note:'I checked the working demo.'})).ok,true);
assert.equal((await hit(`/api/hackers/${h}`,admin)).hacker.balance,25);
assert.equal((await hit(`/api/projects/${p}/rollback`,reviewer,{})).status,403);
assert.equal((await hit(`/api/projects/${p}/rollback`,admin,{})).ok,true);
assert.equal((await hit(`/api/hackers/${h}`,admin)).hacker.balance,0);
assert.equal((await hit(`/api/hackers/${h}/coins`,admin,{amount:100,reason:'Starter event credits'})).ok,true);
assert.equal((await hit(`/api/hackers/${h}`,admin)).hacker.balance,100);
r=await hit('/api/shop',admin,{name:'Sticker pack',description:'Test merch',price:15,inventory:5});assert.equal(r.ok,true);
r=await hit('/api/shop',admin);const item=r.items[0];
assert.equal((await hit('/api/orders',admin,{hacker_id:h,item_id:item.id,quantity:2})).ok,true);
assert.equal((await hit(`/api/hackers/${h}`,admin)).hacker.balance,70);
r=await hit('/api/orders',admin);let order=r.items[0];assert.equal(order.status,'pending');
assert.equal((await hit(`/api/orders/${order.id}/fulfill`,admin,{note:'Sent'})).ok,true);
assert.equal((await hit('/api/orders',admin)).items[0].status,'fulfilled');
assert.equal((await hit('/api/reviewer/leaderboard',reviewer)).status,200);
assert.equal((await hit('/api/decisions?mine=1',reviewer)).items.length,1);
assert.equal((await hit('/api/decisions',admin)).items.length,1);
assert.equal((await hit('/api/staff',reviewer)).status,403);
assert.equal((await hit('/api/audit',admin)).items.length>0,true);
console.log('PASS: staff RBAC, projects, claim, decision, rollback, ledger, shop, order fulfillment, reviewer stats and audit');

assert.equal((await hit('/auth/logout',admin,{})).ok,true);assert.equal((await hit('/api/me',admin)).status,401);console.log('PASS: logout invalidates session');
