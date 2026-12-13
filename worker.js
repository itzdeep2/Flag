const E = new TextEncoder();
const SESSION_HOURS = 72;
const SESSION_COOKIE = '__Host-flag_session';
const STATE_COOKIE = '__Host-flag_oauth_state';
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
async function authenticate(request, env) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!/^[a-f0-9]{64}$/.test(token) || !env.DB) return null;
  const digest = await hash(token);
  const row = await one(env.DB, `SELECT s.slack_id,s.display_name,s.email,s.avatar,s.role,s.team_id
    FROM sessions t JOIN staff s ON t.slack_id=s.slack_id
    WHERE t.token_hash=? AND t.expires_at>? AND s.active=1`, digest, now());
  return row && row.team_id === env.SLACK_TEAM_ID ? row : null;
}
function staffLanding(staff) { return staff.role === 'admin' ? '/staff/admin/' : '/staff/reviewer/'; }
async function startOAuth(request, env) {
  if (!env.SLACK_CLIENT_ID || !env.SLACK_CLIENT_SECRET || !env.SLACK_TEAM_ID || !env.SITE_URL || !env.DB) return redirect('/staff/login.html?error=slack_setup_incomplete');
  const state = random(24);
  const uri = `${env.SITE_URL.replace(/\/$/, '')}/auth/slack/callback`;
  const url = new URL('https://slack.com/openid/connect/authorize');
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid profile email');
  url.searchParams.set('client_id', env.SLACK_CLIENT_ID);
  url.searchParams.set('redirect_uri', uri);
  url.searchParams.set('state', state);
  return redirect(url.toString(), 302, { 'set-cookie': cookie(STATE_COOKIE, state, 600) });
}
async function finishOAuth(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state') || '';
  const original = getCookie(request, STATE_COOKIE);
  const erase = { 'set-cookie': cookie(STATE_COOKIE, '', 0) };
  if (!/^[a-f0-9]{48}$/.test(state) || state !== original || !url.searchParams.get('code')) return redirect('/staff/login.html?error=authorization_cancelled_or_expired', 302, erase);
  if (!env.DB || !env.SLACK_TEAM_ID || !env.SLACK_CLIENT_SECRET) return redirect('/staff/login.html?error=slack_setup_incomplete', 302, erase);
  const uri = `${env.SITE_URL.replace(/\/$/, '')}/auth/slack/callback`;
  try {
    const form = new URLSearchParams({ code: url.searchParams.get('code'), client_id: env.SLACK_CLIENT_ID, client_secret: env.SLACK_CLIENT_SECRET, redirect_uri: uri, grant_type: 'authorization_code' });
    const tokenResp = await fetch('https://slack.com/api/openid.connect.token', { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    const token = await tokenResp.json();
    if (!token.ok || !token.access_token) return redirect('/staff/login.html?error=slack_token_exchange_failed', 302, erase);
    const whoResp = await fetch('https://slack.com/api/openid.connect.userInfo', { headers: { authorization: `Bearer ${token.access_token}` } });
    const who = await whoResp.json();
    const slackId = who['https://slack.com/user_id'];
    const team = who['https://slack.com/team_id'];
    if (!who.ok || !slackId || team !== env.SLACK_TEAM_ID) return redirect('/staff/login.html?error=wrong_slack_workspace', 302, erase);
    const admins = configuredIds(env.ADMIN_SLACK_IDS);
    const reviewers = configuredIds(env.REVIEWER_SLACK_IDS);
    const existing = await one(env.DB, 'SELECT role,active FROM staff WHERE slack_id=?', slackId);
    const role = admins.has(slackId) ? 'admin' : existing?.active ? existing.role : (!existing && reviewers.has(slackId) ? 'reviewer' : null);
    if (!role) return redirect('/staff/login.html?error=not_on_staff_allowlist', 302, erase);
    const displayName = bounded(who.name || who.preferred_username || slackId, 90);
    const email = bounded(who.email || '', 150);
    const avatar = validURL(who.picture || '') || '';
    await run(env.DB, `INSERT INTO staff(slack_id,team_id,display_name,email,avatar,role,active) VALUES(?,?,?,?,?,?,1)
      ON CONFLICT(slack_id) DO UPDATE SET display_name=excluded.display_name,email=excluded.email,avatar=excluded.avatar,
      role=CASE WHEN ?=1 THEN 'admin' ELSE staff.role END,active=CASE WHEN ?=1 THEN 1 ELSE staff.active END,updated_at=CURRENT_TIMESTAMP`,
      slackId, team, displayName, email, avatar, role, admins.has(slackId) ? 1 : 0, admins.has(slackId) ? 1 : 0);
    const tokenValue = random(32);
    await run(env.DB, 'INSERT INTO sessions(token_hash,slack_id,expires_at) VALUES(?,?,?)', await hash(tokenValue), slackId, now() + SESSION_HOURS * 3600);
    const responseHeaders = new Headers({ location: staffLanding({ role }), 'cache-control': 'no-store' });
    responseHeaders.append('set-cookie', cookie(STATE_COOKIE, '', 0));
    responseHeaders.append('set-cookie', cookie(SESSION_COOKIE, tokenValue, SESSION_HOURS * 3600));
    return new Response(null, { status: 302, headers: responseHeaders });
  } catch (e) {
    console.error('Slack callback error', e?.message);
    return redirect('/staff/login.html?error=slack_signin_failed', 302, erase);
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
  if (method === 'GET' && path === '/api/staff') return json({ items:await select(db,'SELECT slack_id,team_id,display_name,email,avatar,role,active,created_at FROM staff ORDER BY role,display_name') });
  if (method === 'POST' && path === '/api/staff') {
    const slackId=bounded(b.slack_id,40),role=bounded(b.role,20),name=bounded(b.display_name,90)||slackId;
    if(!/^[UW][A-Z0-9]{7,15}$/.test(slackId)||!['admin','reviewer'].includes(role))return err('Enter a valid Slack member ID and role.');
    const existing=await one(db,'SELECT * FROM staff WHERE slack_id=?',slackId);
    if(existing){
      if(configuredIds(env.ADMIN_SLACK_IDS).has(slackId)&&role!=='admin')return err('Bootstrap admins cannot be downgraded.',409);
      await run(db,'UPDATE staff SET role=?,active=?,updated_at=CURRENT_TIMESTAMP WHERE slack_id=?',role,b.active===false?0:1,slackId);
    } else {
      await run(db,'INSERT INTO staff(slack_id,team_id,display_name,role,active) VALUES(?,?,?,?,1)',slackId,env.SLACK_TEAM_ID,name,role);
    }
    await audit(db,actor.slack_id,'set_staff_role',`staff:${slackId}`,{role,active:b.active!==false}).run();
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
export default {
  async fetch(request, env) {
    const u = new URL(request.url), path=u.pathname;
    if (path === '/auth/slack/start' && request.method==='GET') return startOAuth(request,env);
    if (path === '/auth/slack/callback' && request.method==='GET') return finishOAuth(request,env);
    if (path === '/staff/login' || path === '/organizer-login' || path === '/organizer-login.html') return redirect('/staff/login.html');
    if (path === '/api/login') return err('Password login was removed. Use Sign in with Slack.',410);
    if (path === '/staff/login.html' || path==='/staff/ui.css') return env.ASSETS.fetch(request);
    if (path === '/auth/logout') {
      if(request.method!=='POST'||request.headers.get('origin')!==u.origin)return err('Forbidden.',403);
      const token=getCookie(request,SESSION_COOKIE);
      if(token && env.DB)await run(env.DB,'DELETE FROM sessions WHERE token_hash=?',await hash(token));
      return json({ok:true},200,{'set-cookie':cookie(SESSION_COOKIE,'',0)});
    }
    if(path.startsWith('/api/') || path.startsWith('/staff/') || path==='/organizer' || path.startsWith('/organizer/')) {
      if(!env.DB)return err('D1 database binding is missing. Follow setup instructions.',503);
      let actor;
      try { actor=await authenticate(request,env); } catch(e) { console.error('Database error',e?.message);return err('Database not initialized. Apply D1 migrations.',503); }
      if(!actor){
        if(path.startsWith('/api/'))return err('Sign in with Slack first.',401);
        return redirect('/staff/login.html');
      }
      if(path==='/organizer' || path.startsWith('/organizer/'))return redirect(staffLanding(actor));
      if(path==='/staff/' || path==='/staff')return redirect(staffLanding(actor));
      if(path.startsWith('/staff/admin') && !staffAdmin(actor))return redirect('/staff/reviewer/');
      if(path.startsWith('/api/')){
        if(!['GET','POST'].includes(request.method))return err('Method not allowed.',405);
        if(request.method==='POST' && request.headers.get('origin')!==u.origin)return err('Cross-origin request rejected.',403);
        try {return await api(request,env,actor,path,u);}catch(e){console.error('API error',e?.message);return err('Request could not be completed.',500);}
      }
      if(!['GET','HEAD'].includes(request.method))return err('Method not allowed.',405);
      return env.ASSETS.fetch(request);
    }
    if(path==='/staff/app.js')return redirect('/staff/login.html');
    if(!['GET','HEAD'].includes(request.method))return err('Method not allowed.',405);
    return env.ASSETS.fetch(request);
  }
};
