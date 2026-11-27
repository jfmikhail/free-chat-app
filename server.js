const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'chat.db');
const db = new DatabaseSync(DB_PATH);
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt TEXT, hash TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, from_id INTEGER, to_id INTEGER, body TEXT, ts INTEGER);
`);
try { db.exec('ALTER TABLE users ADD COLUMN phone TEXT'); } catch {}
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS users_phone ON users(phone)');
const normPhone = (p) => { let d = String(p ?? '').replace(/[\u0660-\u0669]/g, (c) => c.charCodeAt(0) - 0x660).replace(/[^\d+]/g, ''); if (d.startsWith('00')) d = '+' + d.slice(2); else if (d.startsWith('0')) d = '+20' + d.slice(1); else if (!d.startsWith('+')) d = '+' + d; return d; };
const q = {
  userByPhone: db.prepare('SELECT * FROM users WHERE phone = ?'),
  userByName: db.prepare('SELECT * FROM users WHERE name = ?'),
  userById: db.prepare('SELECT id,name FROM users WHERE id = ?'),
  addUser: db.prepare('INSERT INTO users(name,salt,hash,created,phone) VALUES(?,?,?,?,?)'),
  addSession: db.prepare('INSERT INTO sessions(token,user_id) VALUES(?,?)'),
  session: db.prepare('SELECT user_id FROM sessions WHERE token = ?'),
  delSession: db.prepare('DELETE FROM sessions WHERE token = ?'),
  allUsers: db.prepare('SELECT id,name FROM users ORDER BY name'),
  addMsg: db.prepare('INSERT INTO messages(from_id,to_id,body,ts) VALUES(?,?,?,?)'),
  pub: db.prepare('SELECT m.id,m.from_id,m.to_id,m.body,m.ts FROM messages m WHERE to_id = 0 ORDER BY id DESC LIMIT 100'),
  dm: db.prepare('SELECT id,from_id,to_id,body,ts FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 100'),
};
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const clean = (s, n) => String(s ?? '').trim().slice(0, n);

const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
function readBody(req) {
  return new Promise((res) => { let d = ''; req.on('data', (c) => { d += c; if (d.length > 1e4) req.destroy(); }); req.on('end', () => { try { res(JSON.parse(d || '{}')); } catch { res({}); } }); });
}
const json = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'POST' && (url.pathname === '/api/signup' || url.pathname === '/api/login')) {
    const b = await readBody(req);
    const phone = normPhone(b.phone), pw = String(b.password ?? '');
    if (!/^\+?\d{8,15}$/.test(phone)) return json(res, 400, { error: 'اكتب رقم تليفون صحيح' });
    if (pw.length < 4) return json(res, 400, { error: 'كلمة السر لازم تكون 4 حروف على الأقل' });
    let user;
    if (url.pathname === '/api/signup') {
      const name = clean(b.name, 24);
      if (name.length < 2) return json(res, 400, { error: 'الاسم لازم يكون حرفين على الأقل' });
      if (q.userByPhone.get(phone)) return json(res, 409, { error: 'الرقم ده متسجل بالفعل، سجّل دخول' });
      if (q.userByName.get(name)) return json(res, 409, { error: 'الاسم ده مستخدم، اختار اسم تاني' });
      const salt = crypto.randomBytes(16).toString('hex');
      const r = q.addUser.run(name, salt, hash(pw, salt), Date.now(), phone);
      user = { id: Number(r.lastInsertRowid), name };
      broadcastUsers();
    } else {
      const u = q.userByPhone.get(phone);
      if (!u || hash(pw, u.salt) !== u.hash) return json(res, 401, { error: 'الرقم أو كلمة السر غلط' });
      user = { id: u.id, name: u.name };
    }
    const token = crypto.randomBytes(24).toString('hex');
    q.addSession.run(token, user.id);
    return json(res, 200, { token, user });
  }
  if (req.method === 'GET' && url.pathname === '/healthz') return json(res, 200, { ok: true });
  fs.readFile(path.join(__dirname, 'index.html'), (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(data);
  });
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 8192 });
const online = new Map(); // userId -> Set(ws)
const send = (ws, o) => ws.readyState === 1 && ws.send(JSON.stringify(o));
function usersPayload() {
  return { type: 'users', users: q.allUsers.all().map((u) => ({ id: u.id, name: u.name, online: online.has(u.id) })) };
}
function broadcastUsers() { const p = usersPayload(); for (const s of online.values()) for (const ws of s) send(ws, p); }
const fmt = (m) => ({ id: m.id, from: m.from_id, to: m.to_id, body: m.body, ts: m.ts });

wss.on('connection', (ws) => {
  let me = null;
  ws.on('message', (raw) => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (!me) {
      if (m.type !== 'auth') return;
      const s = q.session.get(String(m.token));
      if (!s) return send(ws, { type: 'auth_failed' });
      me = q.userById.get(s.user_id);
      if (!online.has(me.id)) online.set(me.id, new Set());
      online.get(me.id).add(ws);
      send(ws, { type: 'ready', me });
      broadcastUsers();
      return;
    }
    if (m.type === 'history') {
      const peer = Number(m.peer) || 0;
      const rows = peer === 0 ? q.pub.all() : q.dm.all(me.id, peer, peer, me.id);
      return send(ws, { type: 'history', peer, messages: rows.reverse().map(fmt) });
    }
    if (m.type === 'msg') {
      const body = clean(m.body, 1000); const to = Number(m.to) || 0;
      if (!body) return;
      if (to !== 0 && !q.userById.get(to)) return;
      const r = q.addMsg.run(me.id, to, body, Date.now());
      const out = { type: 'msg', message: fmt({ id: Number(r.lastInsertRowid), from_id: me.id, to_id: to, body, ts: Date.now() }) };
      const targets = to === 0 ? [...online.values()].flatMap((s) => [...s]) : [...(online.get(to) || []), ...(online.get(me.id) || [])];
      for (const t of new Set(targets)) send(t, out);
    }
  });
  ws.on('close', () => {
    if (!me) return;
    const s = online.get(me.id); s.delete(ws);
    if (!s.size) online.delete(me.id);
    broadcastUsers();
  });
});
setInterval(() => wss.clients.forEach((c) => c.ping()), 30000);
server.listen(PORT, () => console.log('listening on ' + PORT));
