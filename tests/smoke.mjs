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
const env={DB,SLACK_TEAM_ID:'T12345678',REVIEW_COINS:'25',ASSETS:{fetch:async()=>new Response('static')},SITE_URL:'https://flag.example.org'};
sql.prepare('INSERT INTO staff(slack_id,team_id,display_name,role) VALUES(?,?,?,?)').run('U12345678',env.SLACK_TEAM_ID,'Main admin','admin');
sql.prepare('INSERT INTO staff(slack_id,team_id,display_name,role) VALUES(?,?,?,?)').run('U87654321',env.SLACK_TEAM_ID,'Reviewer','reviewer');
async function addSession(id){const bytes=crypto.getRandomValues(new Uint8Array(32));const token=[...bytes].map(x=>x.toString(16).padStart(2,'0')).join('');const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token));const hashed=[...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,'0')).join('');sql.prepare('INSERT INTO sessions(token_hash,slack_id,expires_at) VALUES(?,?,?)').run(hashed,id,Math.floor(Date.now()/1000)+3600);return token;}
const admin=await addSession('U12345678'),reviewer=await addSession('U87654321');
async function hit(path,who,body,method=body===undefined?'GET':'POST'){
 const headers={cookie:`__Host-flag_session=${who}`,origin:'https://flag.example.org'};
 if(body!==undefined)headers['content-type']='application/json';
 const req=new Request(`https://flag.example.org${path}`,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
 const r=await worker.fetch(req,env);const data=await r.json().catch(()=>({}));return {status:r.status,...data};
}
assert.equal((await hit('/api/me',admin)).staff.role,'admin');
assert.equal((await hit('/staff/admin/',reviewer)).status,302);
assert.equal((await hit('/staff/admin/',admin)).status,200);
assert.equal((await hit('/api/hackers',reviewer)).status,403);
assert.equal((await hit('/api/projects',reviewer)).status,200);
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
