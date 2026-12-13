const E = new TextEncoder();
const SESSION_HOURS = 8;
const SESSION_COOKIE = '__Host-flag_hca_session';
const STATE_COOKIE = '__Host-flag_hca_state';
const json = (value, status = 200, extra = {}) => new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra } });
const err = (message, status = 400) => json({ error: message }, status);
const redirect = (path, status = 302, headers = {}) => new Response(null, { status, headers: { location: path, 'cache-control': 'no-store', ...headers } });
const int = (n) => Number.isSafeInteger(Number(n)) && Number(n) > 0 ? Number(n) : null;
const bounded = (s, max = 400) => typeof s === 'string' ? s.trim().slice(0, max) : '';
const now = () => Math.floor(Date.now() / 1000);
const random = (length = 32) => { const a = crypto.getRandomValues(new Uint8Array(length)); return [...a].map(v => v.toString(16).padStart(2, '0')).join(''); };
const hash = async (s) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', E.encode(s)))].map(v => v.toString(16).padStart(2, '0')).join('');
const getCookie = (request, name) => (request.headers.get('cookie') || '').split(';').map(s => s.trim()).find(s => s.startsWith(name + '='))?.slice(name.length + 1) || '';
const cookie = (name, value, ttl, sameSite = 'Lax') => `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=${sameSite}; Max-Age=${ttl}`;
const select = (db, sql, ...params) => db.prepare(sql).bind(...params).all().then(r => r.results || []);
const one = (db, sql, ...params) => db.prepare(sql).bind(...params).first();
const run = (db, sql, ...params) => db.prepare(sql).bind(...params).run();
const audit = (db, actor, action, target, details = {}) => db.prepare('INSERT INTO audit_log(actor_id,action,target,details) VALUES(?,?,?,?)').bind(actor, action, target, JSON.stringify(details));
const configuredIds = (str) => new Set((str || '').split(',').map(v => v.trim()).filter(Boolean));
const staffAdmin = (staff) => staff.role === 'admin';
const forbidden = () => err('Not allowed for this role.', 403);
const validURL = (value) => { if (!value) return ''; try { const u = new URL(value); if (!['https:', 'http:'].includes(u.protocol)) return null; return u.toString(); } catch { return null; } };
async function bodyJSON(request) {
  if (Number(request.headers.get('content-length') || 0) > 65536) throw Error('Payload too large.');
  const s = await request.text(); if (s.length > 65536) throw Error('Payload too large.');
  return JSON.parse(s || '{}');
}
const emailKey = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim()) ? v.trim().toLowerCase() : '';
const slackKey = v => typeof v === 'string' && /^[UW][A-Z0-9]{7,15}$/.test(v.trim().toUpperCase()) ? v.trim().toUpperCase() : '';
function bootstrap(env) {
  return new Set([...configuredIds(env.ADMIN_EMAILS)].map(emailKey).filter(Boolean).concat([...configuredIds(env.ADMIN_SLACK_IDS)].map(slackKey).filter(Boolean)));
}
async function roleFor(db, env, identity) {
  const email = identity.email || '', slack = identity.verified_slack_id || '';
  const keys = bootstrap(env);
  if ((email && keys.has(email)) || (slack && keys.has(slack))) return 'admin';
  const grants = await select(db, 'SELECT role FROM staff_grants WHERE active=1 AND identifier IN (?,?)', email, slack);
  return grants.some(g=>g.role==='admin') ? 'admin' : grants.some(g=>g.role==='reviewer') ? 'reviewer' : null;
}
async function ensureStaff(db, identity, role) {
  let row = await one(db, 'SELECT * FROM staff WHERE hca_id=?', identity.hca_id);
  if (!row && identity.verified_slack_id) {
    row = await one(db, 'SELECT * FROM staff WHERE slack_id=? AND hca_id IS NULL', identity.verified_slack_id);
  }
  const key = row?.slack_id || `hca:${identity.hca_id}`;
  if (row) {
    await run(db, `UPDATE staff SET hca_id=?,verified_slack_id=?,email=?,display_name=?,role=?,active=1,team_id='hca',updated_at=CURRENT_TIMESTAMP WHERE slack_id=?`, identity.hca_id, identity.verified_slack_id, identity.email, identity.display_name, role, key);
  } else {
    await run(db, `INSERT INTO staff(slack_id,team_id,display_name,email,role,active,hca_id,verified_slack_id) VALUES(?,'hca',?,?,?,1,?,?) ON CONFLICT(slack_id) DO UPDATE SET display_name=excluded.display_name,email=excluded.email,role=excluded.role,active=1,verified_slack_id=excluded.verified_slack_id`, key, identity.display_name, identity.email, role, identity.hca_id, identity.verified_slack_id);
  }
  return {slack_id:key,hca_id:identity.hca_id,verified_slack_id:identity.verified_slack_id,email:identity.email,display_name:identity.display_name,avatar:'',role};
}
async function sessionIdentity(request, env) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!/^[a-f0-9]{64}$/.test(token) || !env.DB) return null;
  return await one(env.DB, `SELECT hca_id,email,verified_slack_id,display_name FROM hca_sessions WHERE token_hash=? AND expires_at>?`, await hash(token), now()) || null;
}
async function authenticate(request, env) {
  const identity = await sessionIdentity(request, env);
  if (!identity) return {identity:null,actor:null};
  const role = await roleFor(env.DB, env, identity);
  if (!role) {
    await run(env.DB, 'UPDATE staff SET active=0 WHERE hca_id=? AND active=1', identity.hca_id);
    return {identity,actor:null};
  }
  return {identity,actor:await ensureStaff(env.DB, identity, role)};
}
function staffLanding(staff) { return staff.role === 'admin' ? '/admin' : '/reviewer'; }
function oauthReady(env) { return Boolean(env.HCA_CLIENT_ID && env.HCA_CLIENT_SECRET && env.SITE_URL && env.DB); }
function callbackURI(env) { return `${env.SITE_URL.replace(/\/$/, '')}/auth/hackclub/callback`; }
async function startOAuth(request, env) {
  if (!oauthReady(env)) return redirect('/staff/login.html?error=hackclub_auth_setup_incomplete');
  const state = random(24);
  const requested = new URL(request.url).searchParams.get('next');
  const next = ['/admin','/reviewer'].includes(requested) ? requested : '';
  const url = new URL('https://auth.hackclub.com/oauth/authorize');
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid profile email slack_id');
  url.searchParams.set('client_id', env.HCA_CLIENT_ID);
  url.searchParams.set('redirect_uri', callbackURI(env));
  url.searchParams.set('state', state);
  return redirect(url.toString(), 302, { 'set-cookie': cookie(STATE_COOKIE, state + (next === '/admin' ? '.a' : next === '/reviewer' ? '.r' : '.n'), 600) });
}
async function finishOAuth(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state') || '';
  const [original, target] = getCookie(request, STATE_COOKIE).split('.');
  const erase = { 'set-cookie': cookie(STATE_COOKIE, '', 0) };
  if (!/^[a-f0-9]{48}$/.test(state) || state !== original || !url.searchParams.get('code')) return redirect('/staff/login.html?error=authorization_cancelled_or_expired', 302, erase);
  if (!oauthReady(env)) return redirect('/staff/login.html?error=hackclub_auth_setup_incomplete',302,erase);
  try {
    const form = new URLSearchParams({ code: url.searchParams.get('code'), client_id: env.HCA_CLIENT_ID, client_secret: env.HCA_CLIENT_SECRET, redirect_uri: callbackURI(env), grant_type: 'authorization_code' });
    const tokenResp = await fetch('https://auth.hackclub.com/oauth/token', { method:'POST', body:form, headers:{'content-type':'application/x-www-form-urlencoded'},redirect:'error' });
    const token = await tokenResp.json();
    if (!tokenResp.ok || typeof token.access_token !== 'string') return redirect('/staff/login.html?error=token_exchange_failed',302,erase);
    // Use provider-authenticated userinfo over TLS; never trust client-supplied identity or decode an unsigned JWT.
    const whoResp = await fetch('https://auth.hackclub.com/oauth/userinfo', { headers:{authorization:`Bearer ${token.access_token}`},redirect:'error' });
    const who = await whoResp.json();
    if (!whoResp.ok || typeof who.sub !== 'string' || !/^ident![A-Za-z0-9_-]{1,100}$/.test(who.sub)) return redirect('/staff/login.html?error=invalid_identity',302,erase);
    const identity = {hca_id:who.sub,email:who.email_verified===true?emailKey(who.email):'',verified_slack_id:slackKey(who.slack_id),display_name:bounded(who.name || who.nickname || 'Hack Club member',90)};
    const role = await roleFor(env.DB,env,identity);
    // Invalidate earlier sessions on sign-in so updated provider claims replace stale snapshots.
    const tokenValue = random(32);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM hca_sessions WHERE hca_id=? OR expires_at<=?').bind(identity.hca_id,now()),
      env.DB.prepare('INSERT INTO hca_sessions(token_hash,hca_id,email,verified_slack_id,display_name,expires_at) VALUES(?,?,?,?,?,?)').bind(await hash(tokenValue),identity.hca_id,identity.email,identity.verified_slack_id,identity.display_name,now()+SESSION_HOURS*3600)
    ]);
    if (role) await ensureStaff(env.DB,identity,role);
    else await run(env.DB,'UPDATE staff SET active=0 WHERE hca_id=?',identity.hca_id);
    const landing = !role || (target==='a' && role!=='admin') ? '/' : target==='r' ? '/reviewer' : staffLanding({role});
    const headers = new Headers({location:landing,'cache-control':'no-store'});
    headers.append('set-cookie',cookie(STATE_COOKIE,'',0));
    headers.append('set-cookie',cookie(SESSION_COOKIE,tokenValue,SESSION_HOURS*3600));
    return new Response(null,{status:302,headers});
  } catch(e) {
    console.error('Hack Club Auth callback failed', e?.name, e?.message);
    return redirect('/staff/login.html?error=hackclub_signin_failed',302,erase);
  }
}
async function api(request, env, actor, path, url) {
  const db = env.DB; const method = request.method;
  const isAdmin = staffAdmin(actor);
  let b = {};
  if (method !== 'GET') { try { b = await bodyJSON(request); } catch { return err('Invalid JSON or request too large.', 400); } }
  if (method === 'GET' && path === '/api/me') return json({ staff: actor });
  if (method === 'GET' && path === '/api/overview') {
    const rows = await Promise.all([
      one(db, "SELECT COUNT(*) AS n FROM projects WHERE status='in_review'"),
      one(db, "SELECT COUNT(*) AS n FROM projects WHERE status='fraud_review'"),
      one(db, "SELECT COUNT(*) AS n FROM projects WHERE status='approved'"),
      one(db, "SELECT COUNT(*) AS n FROM orders WHERE status='pending'"),
      one(db, "SELECT COUNT(*) AS n FROM hackers"),
      one(db, "SELECT COUNT(*) AS n FROM projects WHERE status='rejected'"),
      one(db, "SELECT COUNT(*) AS n FROM decisions WHERE reviewer_id=? AND reverted_at IS NULL", actor.slack_id),
      one(db, "SELECT COALESCE(SUM(amount),0) AS n FROM coin_ledger")
    ]);
    return json({ pending: rows[0].n, fraud: rows[1].n, approved: rows[2].n, fulfillment: rows[3].n, hackers: rows[4].n, rejected: rows[5].n, myReviews: rows[6].n, issuedCoins: rows[7].n });
  }
  if (method === 'GET' && path === '/api/projects') {
    const status = bounded(url.searchParams.get('status') || '', 40);
    const query = bounded(url.searchParams.get('q') || '', 80);
    return json({ items: await select(db, `SELECT p.*,h.handle,h.display_name AS hacker_name,s.display_name AS assigned_name
      FROM projects p JOIN hackers h ON h.id=p.hacker_id LEFT JOIN staff s ON s.slack_id=p.assigned_to
      WHERE (?='' OR p.status=?) AND (?='' OR p.title LIKE ? OR h.handle LIKE ?)
      ORDER BY CASE p.status WHEN 'in_review' THEN 0 WHEN 'fraud_review' THEN 1 ELSE 2 END,p.submitted_at DESC,p.id DESC LIMIT 150`, status, status, query, `%${query}%`, `%${query}%`) });
  }
  const projectMatch = path.match(/^\/api\/projects\/(\d+)$/);
  if (method === 'GET' && projectMatch) {
    const p = await one(db, 'SELECT p.*,h.handle,h.display_name AS hacker_name FROM projects p JOIN hackers h ON h.id=p.hacker_id WHERE p.id=?', +projectMatch[1]);
    if (!p) return err('Project not found.', 404);
    const decisions = await select(db, `SELECT d.*,s.display_name AS reviewer_name FROM decisions d LEFT JOIN staff s ON s.slack_id=d.reviewer_id WHERE project_id=? ORDER BY d.id DESC`, p.id);
    const coinSources = await select(db, 'SELECT id,amount,type,reason,created_at FROM coin_ledger WHERE project_id=? ORDER BY id DESC LIMIT 30', p.id);
    return json({ project: p, decisions, coins: coinSources });
  }
  if (method === 'POST' && path.match(/^\/api\/projects\/\d+\/claim$/)) {
    const id = Number(path.split('/')[3]);
    const res = await run(db, `UPDATE projects SET assigned_to=?,claim_at=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='in_review'
      AND (assigned_to IS NULL OR assigned_to=? OR claim_at<?)`, actor.slack_id, now(), id, actor.slack_id, now() - 1800);
    if (!res.meta?.changes) return err('Already claimed or not awaiting review.', 409);
    await audit(db, actor.slack_id, 'claim_project', `project:${id}`).run();
    return json({ ok: true });
  }
  if (method === 'POST' && path.match(/^\/api\/projects\/\d+\/decide$/)) {
    const id = Number(path.split('/')[3]);
    const verdict = bounded(b.verdict, 30), note = bounded(b.note, 1600);
    if (!['approved','needs_changes','rejected','fraud_review'].includes(verdict) || note.length < 6) return err('Choose a verdict and add a meaningful note (6+ characters).');
    const p = await one(db, 'SELECT * FROM projects WHERE id=?', id);
    if (!p) return err('Project not found.', 404);
    if (p.status !== 'in_review' && !(isAdmin && p.status === 'fraud_review')) return err('This project is not reviewable in its current state.', 409);
    if (!isAdmin && p.assigned_to !== actor.slack_id) return err('Claim this project before deciding.', 403);
    if (!isAdmin && p.status === 'fraud_review') return forbidden();
    const coins = verdict === 'approved' ? Math.min(1000, Math.max(0, Number(env.REVIEW_COINS || 20) || 20)) : 0;
    const queries = [
      db.prepare(`INSERT INTO decisions(project_id,reviewer_id,verdict,previous_status,note,coins_awarded) VALUES(?,?,?,?,?,?)`).bind(id, actor.slack_id, verdict, p.status, note, coins),
      ...(coins ? [db.prepare(`INSERT INTO coin_ledger(hacker_id,project_id,decision_id,amount,type,reason,actor_id)
        VALUES(?,?,last_insert_rowid(),?,'project',?,?)`).bind(p.hacker_id, id, coins, `Approved project: ${p.title}`, actor.slack_id)] : []),
      db.prepare('UPDATE projects SET status=?,assigned_to=NULL,claim_at=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(verdict,id),
      audit(db, actor.slack_id, 'project_decision', `project:${id}`, { verdict, note, coins })
    ];
    await db.batch(queries);
    return json({ ok: true });
  }
  if (method === 'POST' && path.match(/^\/api\/projects\/\d+\/rollback$/)) {
    if (!isAdmin) return forbidden();
    const id = Number(path.split('/')[3]);
    const d = await one(db, 'SELECT * FROM decisions WHERE project_id=? AND reverted_at IS NULL ORDER BY id DESC LIMIT 1', id);
    const p = await one(db, 'SELECT * FROM projects WHERE id=?', id);
    if (!p || !d) return err('No active decision to roll back.', 409);
    if (p.status !== d.verdict) return err('Project state has changed since the decision.', 409);
    const statements = [
      db.prepare('UPDATE decisions SET reverted_at=CURRENT_TIMESTAMP,reverted_by=? WHERE id=?').bind(actor.slack_id,d.id),
      db.prepare('UPDATE projects SET status=?,assigned_to=NULL,claim_at=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(d.previous_status,id)
    ];
    if (d.coins_awarded) statements.push(db.prepare(`INSERT INTO coin_ledger(hacker_id,project_id,decision_id,amount,type,reason,actor_id,reversed_entry_id)
      SELECT hacker_id,project_id,decision_id,-amount,'reversal',?, ?,id FROM coin_ledger
      WHERE decision_id=? AND type='project'`).bind(`Rollback of decision ${d.id}`, actor.slack_id, d.id));
    statements.push(audit(db, actor.slack_id,'rollback_decision',`project:${id}`,{decisionId:d.id,restored:d.previous_status}));
    await db.batch(statements);
    return json({ ok: true });
  }
  if (method === 'GET' && path === '/api/decisions') {
    const mine = !isAdmin || url.searchParams.get('mine') === '1';
    const items = await select(db, `SELECT d.*,p.title AS project_title,p.status AS current_status,h.handle,
      s.display_name AS reviewer_name FROM decisions d JOIN projects p ON p.id=d.project_id
      JOIN hackers h ON h.id=p.hacker_id LEFT JOIN staff s ON s.slack_id=d.reviewer_id
      WHERE (?=0 OR d.reviewer_id=?) ORDER BY d.id DESC LIMIT 200`,mine?1:0,actor.slack_id);
    return json({ items });
  }
  if (method === 'GET' && path === '/api/reviewer/leaderboard') {
    const competition = await one(db, `SELECT * FROM reviewathons WHERE active=1 ORDER BY id DESC LIMIT 1`);
    const where = competition ? 'AND d.created_at>=? AND d.created_at<=?' : '';
    const params = competition ? [competition.starts_at, competition.ends_at] : [];
    const board = await select(db, `SELECT s.slack_id,s.display_name,s.avatar, COUNT(d.id) AS reviews,
      SUM(CASE WHEN d.verdict='approved' THEN 1 ELSE 0 END) AS approved,
      SUM(CASE WHEN d.verdict='rejected' THEN 1 ELSE 0 END) AS rejected
      FROM staff s LEFT JOIN decisions d ON d.reviewer_id=s.slack_id AND d.reverted_at IS NULL ${where}
      WHERE s.active=1 GROUP BY s.slack_id ORDER BY reviews DESC,s.display_name ASC LIMIT 50`,...params);
    return json({ competition, board });
  }
  if (!isAdmin) return forbidden();
  if (method === 'GET' && path === '/api/hackers') {
    const q = bounded(url.searchParams.get('q') || '', 100);
    return json({ items: await select(db, `SELECT h.*,(SELECT COUNT(*) FROM projects p WHERE p.hacker_id=h.id) AS projects,
      (SELECT COALESCE(SUM(amount),0) FROM coin_ledger l WHERE l.hacker_id=h.id) AS balance
      FROM hackers h WHERE ?='' OR h.handle LIKE ? OR h.display_name LIKE ? ORDER BY h.id DESC LIMIT 100`,q,`%${q}%`,`%${q}%`) });
  }
  const hackerMatch = path.match(/^\/api\/hackers\/(\d+)$/);
  if (method === 'GET' && hackerMatch) {
    const id = +hackerMatch[1];
    const hacker = await one(db, 'SELECT h.*,(SELECT COALESCE(SUM(amount),0) FROM coin_ledger WHERE hacker_id=h.id) AS balance FROM hackers h WHERE id=?',id);
    if (!hacker) return err('Hacker not found.',404);
    const projects = await select(db,'SELECT * FROM projects WHERE hacker_id=? ORDER BY id DESC',id);
    const ledger = await select(db,'SELECT l.*,p.title AS project_title FROM coin_ledger l LEFT JOIN projects p ON p.id=l.project_id WHERE l.hacker_id=? ORDER BY l.id DESC LIMIT 150',id);
    const orders = await select(db,'SELECT o.*,i.name AS item_name FROM orders o JOIN shop_items i ON i.id=o.item_id WHERE hacker_id=? ORDER BY o.id DESC',id);
    return json({ hacker, projects, ledger, orders });
  }
  if (method === 'POST' && path === '/api/hackers') {
    const handle = bounded(b.handle,48).replace(/^@/,'');
    const name = bounded(b.display_name,90);
    if (!/^[\w.-]{2,48}$/.test(handle) || !name) return err('Enter a valid handle and display name.');
    try { const r=await run(db,'INSERT INTO hackers(handle,display_name) VALUES(?,?)',handle,name);await audit(db,actor.slack_id,'create_hacker',`hacker:${r.meta.last_row_id}`,{handle}).run();return json({ok:true,id:r.meta.last_row_id}); } catch {return err('Hacker handle already exists.',409);}
  }
  if (method === 'POST' && path === '/api/projects') {
    const hackerId=int(b.hacker_id), title=bounded(b.title,120), description=bounded(b.description,2000), category=bounded(b.category,36)||'other';
    const repo=validURL(b.repository_url||''),demo=validURL(b.demo_url||'');
    if (!hackerId || title.length<3 || repo===null || demo===null) return err('Provide a hacker, project title and valid URLs.');
    if (!await one(db,'SELECT id FROM hackers WHERE id=?',hackerId)) return err('Hacker not found.',404);
    const r=await run(db,'INSERT INTO projects(hacker_id,title,description,category,repository_url,demo_url) VALUES(?,?,?,?,?,?)',hackerId,title,description,category,repo,demo);
    await audit(db,actor.slack_id,'create_project',`project:${r.meta.last_row_id}`,{title}).run();return json({ok:true,id:r.meta.last_row_id});
  }
  if (method === 'POST' && path.match(/^\/api\/hackers\/\d+\/coins$/)) {
    const id=+path.split('/')[3],amount=Number(b.amount),reason=bounded(b.reason,240);
    if (!Number.isSafeInteger(amount) || Math.abs(amount)>100000 || amount===0 || reason.length<5) return err('Use a nonzero amount within ±100,000 and a reason (5+ characters).');
    const row=await one(db,'SELECT id,(SELECT COALESCE(SUM(amount),0) FROM coin_ledger WHERE hacker_id=?) AS balance FROM hackers WHERE id=?',id,id);
    if (!row) return err('Hacker not found.',404);
    if (row.balance+amount<0) return err('Cannot make the account balance negative.',409);
    await db.batch([db.prepare("INSERT INTO coin_ledger(hacker_id,amount,type,reason,actor_id) VALUES(?,?,'manual',?,?)").bind(id,amount,reason,actor.slack_id),audit(db,actor.slack_id,'adjust_coins',`hacker:${id}`,{amount,reason})]);
    return json({ok:true});
  }
  if (method === 'GET' && path === '/api/ledger') return json({ items: await select(db, `SELECT l.*,h.handle,p.title AS project_title FROM coin_ledger l JOIN hackers h ON h.id=l.hacker_id LEFT JOIN projects p ON p.id=l.project_id ORDER BY l.id DESC LIMIT 250`) });
  if (method === 'GET' && path === '/api/shop') return json({ items: await select(db,'SELECT * FROM shop_items ORDER BY id DESC') });
  if (method === 'POST' && path === '/api/shop') {
    const name=bounded(b.name,120),description=bounded(b.description,700),price=Number(b.price),stock=Number(b.inventory);
    if(name.length<2||!Number.isSafeInteger(price)||price<0||price>1000000||!Number.isSafeInteger(stock)||stock<0||stock>1000000)return err('Invalid item, price or inventory.');
    const r=await run(db,'INSERT INTO shop_items(name,description,price,inventory,active) VALUES(?,?,?,?,1)',name,description,price,stock);
    await audit(db,actor.slack_id,'create_item',`item:${r.meta.last_row_id}`,{name,price,stock}).run();return json({ok:true});
  }
  if (method === 'POST' && path.match(/^\/api\/shop\/\d+\/update$/)) {
    const id=+path.split('/')[3],name=bounded(b.name,120),price=Number(b.price),stock=Number(b.inventory), active=b.active?1:0,description=bounded(b.description,700);
    if(name.length<2||!Number.isSafeInteger(price)||price<0||!Number.isSafeInteger(stock)||stock<0)return err('Invalid item details.');
    const r=await run(db,'UPDATE shop_items SET name=?,description=?,price=?,inventory=?,active=? WHERE id=?',name,description,price,stock,active,id);
    if(!r.meta.changes)return err('Item not found.',404);
    await audit(db,actor.slack_id,'update_item',`item:${id}`,{name,price,stock,active}).run();return json({ok:true});
  }
  if (method === 'GET' && path === '/api/orders') return json({ items: await select(db, `SELECT o.*,h.handle,i.name AS item_name FROM orders o JOIN hackers h ON h.id=o.hacker_id JOIN shop_items i ON i.id=o.item_id ORDER BY CASE o.status WHEN 'pending' THEN 0 ELSE 1 END,o.id DESC LIMIT 200`) });
  if (method === 'POST' && path === '/api/orders') {
    const hackerId=int(b.hacker_id),itemId=int(b.item_id),qty=int(b.quantity);
    if (!hackerId||!itemId||!qty||qty>100) return err('Invalid hacker, item or quantity.');
    const user=await one(db,'SELECT id,(SELECT COALESCE(SUM(amount),0) FROM coin_ledger WHERE hacker_id=?) AS balance FROM hackers WHERE id=?',hackerId,hackerId);
    const item=await one(db,'SELECT * FROM shop_items WHERE id=?',itemId);
    if(!user||!item||!item.active)return err('Hacker or active item not found.',404);
    const total=item.price*qty;
    if(item.inventory<qty||user.balance<total)return err('Insufficient stock or coins.',409);
    await db.batch([
      db.prepare('UPDATE shop_items SET inventory=inventory-? WHERE id=? AND inventory>=?').bind(qty,itemId,qty),
      db.prepare('INSERT INTO orders(hacker_id,item_id,quantity,total) VALUES(?,?,?,?)').bind(hackerId,itemId,qty,total),
      ...(total?[db.prepare("INSERT INTO coin_ledger(hacker_id,order_id,amount,type,reason,actor_id) VALUES(?,last_insert_rowid(),?,'purchase',?,?)").bind(hackerId,-total,`Shop purchase: ${item.name} x${qty}`,actor.slack_id)]:[]),
      audit(db,actor.slack_id,'create_order',`hacker:${hackerId}`,{itemId,qty,total})
    ]);
    return json({ok:true});
  }
  if (method === 'POST' && path.match(/^\/api\/orders\/\d+\/(fulfill|cancel)$/)) {
    const match=path.match(/^\/api\/orders\/(\d+)\/(fulfill|cancel)$/),id=+match[1],action=match[2],o=await one(db,'SELECT o.*,i.name AS item_name FROM orders o JOIN shop_items i ON i.id=o.item_id WHERE o.id=?',id);
    if (!o) return err('Order not found.',404);
    if(o.status!=='pending')return err('This order is already closed.',409);
    if(action==='fulfill') {
      await db.batch([db.prepare("UPDATE orders SET status='fulfilled',fulfilled_by=?,fulfilled_at=CURRENT_TIMESTAMP,note=? WHERE id=?").bind(actor.slack_id,bounded(b.note,500),id),audit(db,actor.slack_id,'fulfill_order',`order:${id}`,{note:bounded(b.note,500)})]);
    } else {
      await db.batch([
        db.prepare("UPDATE orders SET status='cancelled',note=? WHERE id=?").bind(bounded(b.note,500),id),
        db.prepare('UPDATE shop_items SET inventory=inventory+? WHERE id=?').bind(o.quantity,o.item_id),
        ...(o.total?[db.prepare("INSERT INTO coin_ledger(hacker_id,order_id,amount,type,reason,actor_id) VALUES(?,?,?,'refund',?,?)").bind(o.hacker_id,id,o.total,`Cancelled order #${id}`,actor.slack_id)]:[]),
        audit(db,actor.slack_id,'cancel_order',`order:${id}`,{refund:o.total})
      ]);
    }
    return json({ok:true});
  }
  if (method === 'GET' && path === '/api/staff') {
    const items=await select(db,'SELECT identifier,role,active,created_at FROM staff_grants ORDER BY active DESC,role,identifier');
    const roots=bootstrap(env);
    for (const identifier of roots) {
      const existing=items.find(x=>x.identifier===identifier);
      if(existing) Object.assign(existing,{role:'admin',active:1,bootstrap:true});
      else items.push({identifier,role:'admin',active:1,bootstrap:true});
    }
    return json({items});
  }
  if (method === 'POST' && path === '/api/staff') {
    const identifier=emailKey(b.identifier)||slackKey(b.identifier), role=b.role;
    if(!identifier||!['admin','reviewer'].includes(role)||typeof b.active!=='boolean')return err('Enter a valid email or Slack member ID, role and access status.');
    if(bootstrap(env).has(identifier))return err('Bootstrap admins are managed through Cloudflare runtime settings.',409);
    await db.batch([
      db.prepare(`INSERT INTO staff_grants(identifier,role,active) VALUES(?,?,?) ON CONFLICT(identifier) DO UPDATE SET role=excluded.role,active=excluded.active,updated_at=CURRENT_TIMESTAMP`).bind(identifier,role,b.active?1:0),
      audit(db,actor.slack_id,'set_staff_role','staff:'+identifier,{role,active:b.active})
    ]);
    // Refresh affected existing staff rows for statistics; all protected requests independently resolve the live grants.
    const affected=await select(db,'SELECT hca_id,email,verified_slack_id,slack_id FROM staff WHERE hca_id IS NOT NULL AND (email=? OR verified_slack_id=?)',identifier,identifier);
    for(const person of affected){const effective=await roleFor(db,env,person);await run(db,'UPDATE staff SET role=COALESCE(?,role),active=? WHERE slack_id=?',effective,effective?1:0,person.slack_id);}
    return json({ok:true});
  }
  if (method === 'GET' && path === '/api/reviewathons') return json({ items:await select(db,'SELECT * FROM reviewathons ORDER BY id DESC LIMIT 30') });
  if (method === 'POST' && path === '/api/reviewathons') {
    const title=bounded(b.title,120),starts=bounded(b.starts_at,35),ends=bounded(b.ends_at,35);
    if(title.length<3||!Number.isFinite(Date.parse(starts))||!Number.isFinite(Date.parse(ends))||Date.parse(ends)<=Date.parse(starts))return err('Enter a title and valid start/end timestamps.');
    await db.batch([db.prepare('UPDATE reviewathons SET active=0 WHERE active=1'),db.prepare('INSERT INTO reviewathons(title,starts_at,ends_at,active,created_by) VALUES(?,?,?,?,?)').bind(title,new Date(starts).toISOString().replace('T',' ').slice(0,19),new Date(ends).toISOString().replace('T',' ').slice(0,19),1,actor.slack_id),audit(db,actor.slack_id,'start_reviewathon','reviewathon:new',{title,starts,ends})]);
    return json({ok:true});
  }
  if (method === 'POST' && path.match(/^\/api\/reviewathons\/\d+\/stop$/)) {
    const id=+path.split('/')[3];await db.batch([db.prepare('UPDATE reviewathons SET active=0 WHERE id=?').bind(id),audit(db,actor.slack_id,'stop_reviewathon',`reviewathon:${id}`)]);return json({ok:true});
  }
  if (method === 'GET' && path === '/api/audit') return json({ items:await select(db,'SELECT a.*,s.display_name AS actor_name FROM audit_log a LEFT JOIN staff s ON s.slack_id=a.actor_id ORDER BY a.id DESC LIMIT 200') });
  return err('Unknown staff API route.',404);
}
async function asset(request,env,path,privatePage=false) {
  const response=await env.ASSETS.fetch(new Request(new URL(path,request.url),request));
  if(!privatePage)return response;
  const headers=new Headers(response.headers);headers.set('cache-control','private, no-store');
  return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
}
export default {
  async fetch(request, env) {
    const u=new URL(request.url), path=u.pathname;
    if(path==='/auth/hackclub/start' && request.method==='GET')return startOAuth(request,env);
    if(path==='/auth/hackclub/callback' && request.method==='GET')return finishOAuth(request,env);
    if(['/auth/slack/start','/auth/slack/callback','/api/login'].includes(path))return err('Legacy login removed. Use Hack Club Auth.',410);
    if(['/staff/login','/organizer-login','/organizer-login.html'].includes(path))return redirect('/staff/login.html');
    if(path==='/auth/logout'){
      if(request.method!=='POST'||request.headers.get('origin')!==u.origin)return err('Forbidden.',403);
      const token=getCookie(request,SESSION_COOKIE);
      if(token&&env.DB)await run(env.DB,'DELETE FROM hca_sessions WHERE token_hash=?',await hash(token));
      return json({ok:true},200,{'set-cookie':cookie(SESSION_COOKIE,'',0)});
    }
    // Explicit static allowlist prevents alternate asset URLs bypassing staff checks.
    const publicAssets={'/':'/index.html','/index.html':'/index.html','/style.css':'/style.css','/script.js':'/script.js','/assets/hackclub-flag.png':'/assets/hackclub-flag.png','/staff/login.html':'/staff/login.html','/staff/ui.css':'/staff/ui.css'};
    if(Object.hasOwn(publicAssets,path))return ['GET','HEAD'].includes(request.method)?asset(request,env,publicAssets[path]):err('Method not allowed.',405);
    const adminPath=['/admin','/admin/','/admin.html','/admin/index.html','/staff/admin','/staff/admin/','/staff/admin/index.html','/staff/admin.html'].includes(path);
    const reviewerPath=['/reviewer','/reviewer/','/reviewer.html','/reviewer/index.html','/staff/reviewer','/staff/reviewer/','/staff/reviewer/index.html','/staff/reviewer.html'].includes(path);
    const staffRoot=['/staff','/staff/','/organizer','/organizer/','/organizer/index.html'].includes(path);
    const apiPath=path.startsWith('/api/');
    if(adminPath||reviewerPath||staffRoot||apiPath||path==='/staff/app.js'){
      if(!env.DB)return err('D1 database binding missing.',503);
      let auth;
      try{auth=await authenticate(request,env);}catch(e){console.error('Authentication database error');return err('Database not initialized. Apply D1 migrations.',503);}
      const {identity,actor}=auth;
      if(!actor){
        if(apiPath)return err('Staff authentication required.',identity?403:401);
        if(path==='/staff/app.js'||identity)return redirect('/');
        const next=adminPath?'?next=/admin':reviewerPath?'?next=/reviewer':'';
        return redirect('/auth/hackclub/start'+next);
      }
      if(adminPath && !staffAdmin(actor))return redirect('/');
      if(apiPath){
        if(!['GET','POST'].includes(request.method))return err('Method not allowed.',405);
        if(request.method==='POST'&&request.headers.get('origin')!==u.origin)return err('Cross-origin request rejected.',403);
        try{return await api(request,env,actor,path,u);}catch(e){console.error('Staff API error',e?.message);return err('Request could not be completed.',500);}
      }
      if(!['GET','HEAD'].includes(request.method))return err('Method not allowed.',405);
      if(staffRoot)return redirect(staffLanding(actor));
      if(adminPath&&path!=='/admin')return redirect('/admin');
      if(reviewerPath&&path!=='/reviewer')return redirect('/reviewer');
      return asset(request,env,adminPath?'/staff/admin/index.html':reviewerPath?'/staff/reviewer/index.html':'/staff/app.js',true);
    }
    return err('Not found.',404);
  }
};
