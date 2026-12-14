'use strict';
// Сервер шахмат: аккаунты, рейтинг Elo, онлайн-присутствие, админ-панель.
// Без внешних зависимостей. Настройки берутся из переменных окружения:
//   TOKEN_SECRET  — длинная случайная строка (подпись входа)
//   ADMIN_CODE    — код админ-панели
//   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN — постоянное хранилище (иначе данные пропадут при перезапуске)
//   ALLOWED_ORIGIN — адрес твоего сайта (необязательно), например https://имя.github.io
const http = require('http'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const PORT = process.env.PORT || 8080;
const SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN = process.env.ADMIN_CODE || '';
const ORIGIN = process.env.ALLOWED_ORIGIN || '*';

function makeStore() {
  const U = process.env.UPSTASH_REDIS_REST_URL, T = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (U && T) {
    const rc = async cmd => {
      const r = await fetch(U, { method: 'POST', headers: { Authorization: 'Bearer ' + T, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
      const j = await r.json(); if (j.error) throw new Error(j.error); return j.result;
    };
    return {
      kind: 'redis',
      async get(k) { const v = await rc(['HGET', 'chess:users', k]); return v ? JSON.parse(v) : null; },
      async set(k, u) { await rc(['HSET', 'chess:users', k, JSON.stringify(u)]); },
      async all() { const a = (await rc(['HGETALL', 'chess:users'])) || []; const o = []; for (let i = 0; i < a.length; i += 2) o.push(JSON.parse(a[i + 1])); return o; }
    };
  }
  const file = process.env.DATA_FILE || path.join(__dirname, 'data.json');
  let db = {}; try { db = JSON.parse(fs.readFileSync(file, 'utf8')); } catch {}
  let t = null; const save = () => { clearTimeout(t); t = setTimeout(() => fs.writeFile(file, JSON.stringify(db), () => {}), 500); };
  console.log('ВНИМАНИЕ: нет Redis — данные хранятся в файле и пропадут при перезапуске на бесплатном хостинге');
  return { kind: 'file', async get(k) { return db[k] || null; }, async set(k, u) { db[k] = u; save(); }, async all() { return Object.values(db); } };
}
const store = makeStore();

const b64u = s => Buffer.from(s).toString('base64url');
const mac = p => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
const sign = o => { const p = b64u(JSON.stringify(o)); return p + '.' + mac(p); };
const verify = t => {
  try {
    const [p, s] = String(t).split('.'), e = mac(p);
    if (!s || s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
    const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > Date.now() ? o : null;
  } catch { return null; }
};
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => new Promise((res, rej) => crypto.scrypt(pw, salt, 32, (e, k) => e ? rej(e) : res(salt + ':' + k.toString('hex'))));
const check = async (pw, st) => { const [salt, h] = st.split(':'); const x = (await hash(pw, salt)).split(':')[1]; return crypto.timingSafeEqual(Buffer.from(x), Buffer.from(h)); };
const sha = s => crypto.createHash('sha256').update(String(s)).digest();

const hits = new Map(), bad = new Map(), pres = new Map();
function limited(key, max, ms) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < ms);
  if (a.length >= max) { hits.set(key, a); return true; }
  a.push(now); hits.set(key, a); return false;
}
const blocked = ip => { const a = (bad.get(ip) || []).filter(t => Date.now() - t < 9e5); bad.set(ip, a); return a.length >= 8; };
const fail = ip => { const a = bad.get(ip) || []; a.push(Date.now()); bad.set(ip, a); };
const pub = u => ({ u: u.u, elo: u.elo, g: u.g, w: u.w, d: u.d, l: u.l });
let lb = { t: 0, v: [] };
async function board() {
  if (Date.now() - lb.t < 20000) return lb.v;
  const all = (await store.all()).filter(u => u.g > 0).sort((a, b) => b.elo - a.elo);
  lb = { t: Date.now(), v: all.slice(0, 20).map(u => ({ u: u.u, elo: u.elo, g: u.g })) }; return lb.v;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of pres) if (n - v.seen > 6e5) pres.delete(k); }, 60000).unref();

const server = http.createServer(async (req, res) => {
  const hdr = { 'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Cache-Control': 'no-store' };
  const send = (code, obj) => { res.writeHead(code, { ...hdr, 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
  if (req.method === 'OPTIONS') { res.writeHead(204, hdr); return res.end(); }
  try {
    const body = await new Promise(r => {
      let d = ''; req.on('data', c => { d += c; if (d.length > 4096) { r(null); req.destroy(); } });
      req.on('end', () => { try { r(d ? JSON.parse(d) : {}); } catch { r(null); } }); req.on('close', () => r(null));
    });
    if (body === null) return send(400, { error: 'Некорректный запрос' });
    const p = new URL(req.url, 'http://x').pathname;
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const auth = verify((req.headers.authorization || '').replace(/^Bearer /, ''));

    if (p === '/') return send(200, { ok: 1, store: store.kind });

    if (p === '/register' || p === '/login') {
      const name = String(body.u || '').trim(), pw = String(body.p || '');
      if (limited('a' + ip, 20, 600000)) return send(429, { error: 'Слишком много попыток, подожди немного' });
      if (!/^[A-Za-z0-9А-Яа-яЁё_-]{3,16}$/.test(name)) return send(400, { error: 'Ник: 3–16 символов (буквы, цифры, _ и -)' });
      if (pw.length < 6 || pw.length > 64) return send(400, { error: 'Пароль: от 6 до 64 символов' });
      const k = name.toLowerCase();
      let u = await store.get(k);
      if (p === '/register') {
        if (limited('r' + ip, 5, 3600000)) return send(429, { error: 'Слишком много регистраций с этого адреса' });
        if (u) return send(409, { error: 'Такой ник уже занят' });
        u = { u: name, h: await hash(pw), elo: 1000, g: 0, w: 0, d: 0, l: 0, t: Date.now(), last: 0 };
        await store.set(k, u);
      } else if (!u || !(await check(pw, u.h))) return send(401, { error: 'Неверный ник или пароль' });
      return send(200, { token: sign({ k, n: u.u, exp: Date.now() + 30 * 864e5 }), user: pub(u) });
    }

    if (p === '/me') {
      if (!auth) return send(401, { error: 'Нужно войти' });
      const u = await store.get(auth.k); if (!u) return send(401, { error: 'Нужно войти' });
      return send(200, { user: pub(u) });
    }

    if (p === '/result') {
      if (!auth) return send(401, { error: 'Нужно войти' });
      const u = await store.get(auth.k); if (!u) return send(401, { error: 'Нужно войти' });
      if (Date.now() - (u.last || 0) < 15000) return send(429, { error: 'Слишком часто' });
      const r = Math.max(100, Math.min(3200, +((body.bot || {}).r) || 0));
      if (!r || !['w', 'd', 'l'].includes(body.res)) return send(400, { error: 'Некорректные данные' });
      const s = { w: 1, d: .5, l: 0 }[body.res], K = u.g < 20 ? 40 : 24, e = 1 / (1 + Math.pow(10, (r - u.elo) / 400));
      const old = u.elo; u.elo = Math.max(100, old + Math.max(-60, Math.min(60, Math.round(K * (s - e)))));
      u.g++; u[body.res]++; u.last = Date.now(); await store.set(auth.k, u);
      return send(200, { user: pub(u), delta: u.elo - old });
    }

    if (p === '/leaderboard') return send(200, { top: await board() });

    if (p === '/ping') {
      const id = String(body.id || ''); if (!/^[\w-]{8,64}$/.test(id)) return send(400, { error: 'id' });
      const n = Date.now(), o = pres.get(id), keep = o && n - o.seen < 3e5;
      pres.set(id, { id, u: auth ? auth.n : null, a: body.a === 'game' ? 'game' : 'menu', m: String(body.m || '').slice(0, 24), b: String(body.b || '').slice(0, 24), first: keep ? o.first : n, seen: n });
      let on = 0; for (const v of pres.values()) if (n - v.seen < 60000) on++;
      return send(200, { ok: 1, online: on });
    }

    if (p === '/admin/active') {
      if (!ADMIN) return send(403, { error: 'Админ-код не задан на сервере' });
      if (blocked(ip)) return send(429, { error: 'Слишком много неверных попыток' });
      if (!crypto.timingSafeEqual(sha(req.headers['x-admin'] || ''), sha(ADMIN))) { fail(ip); return send(403, { error: 'Неверный код' }); }
      const n = Date.now();
      const online = [...pres.values()].filter(v => n - v.seen < 60000).sort((a, b) => a.first - b.first)
        .map(v => ({ n: v.u, id: v.id.slice(0, 4), a: v.a, m: v.m, b: v.b, since: n - v.first }));
      const all = await store.all();
      return send(200, { online, players: online.filter(v => v.n).length, guests: online.filter(v => !v.n).length, total: all.length, store: store.kind, top: all.filter(u => u.g > 0).sort((a, b) => b.elo - a.elo).slice(0, 10).map(pub) });
    }
    send(404, { error: 'Не найдено' });
  } catch (e) { console.error(e); send(500, { error: 'Ошибка сервера' }); }
});
server.listen(PORT, () => console.log('chess api on', PORT));
