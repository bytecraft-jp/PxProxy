'use strict';
// pxproxy の動作確認用サイト。わざと脆弱に作ってあるので、公開しないこと。
// - 127.0.0.1 だけで待ち受け、Host が localhost / 127.0.0.1 以外のリクエストは断る
// - 画面の文言・操作手順・データは、同じフォルダの data.sqlite に入っている（投稿や残高もここに保存する）
// - ほかのファイルの読み出し・コマンドの実行・外部への通信はしない
//
// 使い方: node server.js [--port 8000] [--delay 100] [--db data.sqlite]

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { setTimeout: sleep } = require('node:timers/promises');
const { parseArgs } = require('node:util');
const { DatabaseSync } = require('node:sqlite');

const { values: opts } = parseArgs({ options: { port: { type: 'string', default: '8000' }, delay: { type: 'string', default: '100' }, db: { type: 'string', default: path.join(__dirname, 'data.sqlite') } } });
const PORT = Number(opts.port);
/** 同時実行のページで「確認」から「更新」までに空ける時間（ミリ秒） */
const DELAY = Number(opts.delay);
function quit(message) {
  console.error(message);
  process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535 || !Number.isInteger(DELAY) || DELAY < 0 || DELAY > 10000) quit('--port は 0〜65535、--delay は 0〜10000 の整数で指定してください');
if (!fs.existsSync(opts.db)) quit(`データファイルがありません: ${opts.db}`);
const MAX_BODY = 1024 * 1024;

// ---- データ -------------------------------------------------------------------

const db = new DatabaseSync(opts.db);
if (db.prepare('PRAGMA user_version').get().user_version !== 4) quit(`データファイルの版が違います。この server.js と一緒に作られた data.sqlite を使ってください: ${opts.db}`);
const run = (sql, ...args) => db.prepare(sql).run(...args);
const get = (sql, ...args) => db.prepare(sql).get(...args);
const all = (sql, ...args) => db.prepare(sql).all(...args);
/** 掲示板・記録を残す件数 */
const KEEP = 50;

const TEXTS = new Map(all('SELECT key, value FROM texts').map((r) => [r.key, r.value]));
/** 文言を取り出し、[[名前]] を values の値に置き換える（値のエスケープは呼ぶ側で行う） */
function T(key, values = {}) {
  if (!TEXTS.has(key)) throw new Error(`文言がありません: ${key}`);
  return TEXTS.get(key).replace(/\[\[(\w+)\]\]/g, (_, name) => {
    if (!Object.hasOwn(values, name)) throw new Error(`${key} の値がありません: ${name}`);
    return String(values[name]);
  });
}
/** 模擬の応答。無ければ undefined */
const fake = (kind, input) => get('SELECT output FROM fakes WHERE kind = ? AND input = ?', kind, input)?.output;
/** { 名前: { password, role, email } } */
const users = () => Object.fromEntries(all('SELECT * FROM users ORDER BY rowid').map(({ name, ...u }) => [name, u]));
const records = (pathname) => all('SELECT value FROM records WHERE path = ? ORDER BY id', pathname).map((r) => JSON.parse(r.value));
function addRecord(pathname, value) {
  run('INSERT INTO records(path, value) VALUES (?, ?)', pathname, JSON.stringify(value));
  run('DELETE FROM records WHERE path = ? AND id NOT IN (SELECT id FROM records WHERE path = ? ORDER BY id DESC LIMIT ?)', pathname, pathname, KEEP);
}
/** 練習問題をクリアしたことを記録する（脆弱な版で成功したときに呼ぶ） */
const solve = (id) => run('INSERT OR IGNORE INTO solved VALUES (?)', id);
function restoreAll() {
  for (const memory of [cache, failures, resetKeys, giftTokens]) memory.clear();
  const changed = ['users', 'items', 'orders', 'posts'];
  db.exec(`BEGIN; ${['sessions', 'races', 'records', 'solved', ...changed].map((t) => `DELETE FROM ${t};`).join(' ')} ${changed.map((t) => `INSERT INTO ${t} SELECT * FROM initial_${t};`).join(' ')} COMMIT;`);
}

// ---- 応答の部品 ---------------------------------------------------------------

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
/** 共通の枠に入れるページ。枠は handle で付ける */
const frame = (title, body, extra = {}) => ({ status: 200, type: 'text/html; charset=utf-8', title, body, ...extra });
const page = (key, values = {}, extra = {}) => frame(T(`${key}.title`), T(key, values), extra);
const json = (value, status = 200) => ({ status, type: 'application/json; charset=utf-8', body: JSON.stringify(value) });
const text = (body, status = 200) => ({ status, type: 'text/plain; charset=utf-8', body });
/** フォームを送った後の画面 */
const result = (key, message, status = 200) => frame(T(`${key}.title`), T('result', { message: esc(message) }), { status });
const redirect = (location, headers = {}) => ({ status: 302, body: '', headers: { Location: location, ...headers } });
/** 店の中の URL だけを返す。ほかのサイトを指すときは undefined */
function localPath(url) {
  const base = 'http://site.invalid';
  const to = URL.canParse(url, base) ? new URL(url, base) : undefined;
  // 先頭の // は別ホストの指定になるので 1 つにまとめる
  return to?.origin === base ? to.pathname.replace(/^\/+/, '/') + to.search : undefined;
}
const notFound = () => text(T('error.not_found'), 404);

const CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
/** 対策済みのページに付けるヘッダ */
const SAFE_HEADERS = { 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
/** 画面のスクリプトを動かすページは、対策済みでもインラインのスクリプトを許す */
const withScript = (res, safe) => (safe ? { ...res, headers: { 'Content-Security-Policy': `${CSP}; script-src 'unsafe-inline'; connect-src 'self'` } } : res);

const routes = new Map();
function route(method, pathname, handler, safe = false) {
  routes.set(`${method} ${pathname}`, { method, pathname, handler, safe });
}
/** 脆弱な版（/x）と対策済みの版（/safe/x）を並べて登録する */
function pair(method, pathname, handler) {
  for (const safe of [false, true]) {
    const self = (safe ? '/safe' : '') + pathname;
    route(method, self, (ctx) => handler({ ...ctx, safe, self }), safe);
  }
}
/** この画面で保存した内容の一覧 */
const savedList = (key, self) => (TEXTS.has(`${key}.saved`) ? T('saved', { label: T(`${key}.saved`), rows: records(self).map((v) => `<li>${esc(JSON.stringify(v))}`).join('') || T('saved.none') }) : '');
/** 入力フォームのページ（GET）と、その送信先（POST） */
function formPair(pathname, key, handler) {
  pair('GET', pathname, ({ self }) => page(key, { saved: savedList(key, self) }));
  pair('POST', pathname, handler);
}
/** JSON を POST する API。GET は、画面のスクリプトからそれを呼ぶページ */
function apiPair(pathname, key, handler) {
  pair('GET', pathname, ({ self, safe }) => withScript(frame(T(`${key}.title`), T(key) + T('api', { path: self })), safe));
  pair('POST', pathname, (ctx) => {
    let input = null;
    try {
      input = JSON.parse(ctx.body);
    } catch {
      // 下でまとめて断る
    }
    return input !== null && typeof input === 'object' ? handler({ ...ctx, input }) : json({ error: T('error.json') }, 400);
  });
}

// ---- 決まった内容を返すページ --------------------------------------------------------

for (const c of all('SELECT * FROM contents')) {
  const res = { status: c.status, type: c.type, body: c.body, headers: JSON.parse(c.headers), ...(c.title !== null && { title: c.title }) };
  route('GET', c.path, () => res);
}
const basicPage = routes.get('GET /basic').handler;
route('GET', '/basic', ({ req }) => (req.headers.authorization === `Basic ${Buffer.from('demo:demo').toString('base64')}` ? basicPage() : { ...text(T('error.login'), 401), headers: { 'WWW-Authenticate': 'Basic realm="demo"' } }));

// ---- ログイン -------------------------------------------------------------------

/** ログインを求める画面。ログインした後は、開こうとしていた画面に戻す */
const needLogin = ({ req, safe }) => page('need_login', { p: safe ? '/safe' : '', next: encodeURIComponent(req.method === 'GET' ? req.url : '/') }, { status: 401 });
/** 失敗した回数。30 秒で消えるので保存しない */
const failures = new Map();
function locked(key) {
  const now = Date.now();
  for (const [k, f] of failures) if (f.until < now) failures.delete(k);
  return (failures.get(key)?.count ?? 0) >= 5;
}
const addFailure = (key) => failures.set(key, { count: (failures.get(key)?.count ?? 0) + 1, until: Date.now() + 30_000 });
const newId = () => crypto.randomBytes(16).toString('hex');
pair('GET', '/login', ({ cookies, safe }) => page('login', { p: safe ? '/safe' : '' }, !safe && !cookies.pxsid ? { headers: { 'Set-Cookie': `pxsid=${newId()}; Path=/` } } : {}));
pair('POST', '/login', ({ form, cookies, q, safe }) => {
  const name = form.get('user') ?? '';
  const known = get('SELECT password FROM users WHERE name = ?', name);
  const ok = known !== undefined && known.password === form.get('password');
  const fail = (key, status = 401) => frame(T('login.title'), T('notice', { message: T(key) }) + T('login', { p: safe ? '/safe' : '' }), { status });
  if (safe) {
    if (locked(name)) return fail('login.locked', 429);
    if (!ok) {
      addFailure(name);
      return fail('login.failed');
    }
    failures.delete(name);
  }
  if (!ok) return fail(known ? 'login.bad_password' : 'login.no_user');
  if (!safe && name === 'carol') solve('auth');
  // 脆弱な版は、ログイン前から持っていた Cookie の値を使い続ける
  const sid = !safe && /^[\w-]{1,64}$/.test(cookies.pxsid ?? '') ? cookies.pxsid : newId();
  // 店が発行した形ではない値 = 利用者が決めた値
  if (!/^[0-9a-f]{32}$/.test(sid)) solve('fixation');
  run('INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)', sid, name, newId());
  return redirect((q.has('next') ? localPath(q.get('next')) : undefined) ?? `${safe ? '/safe' : ''}/mypage`, { 'Set-Cookie': `pxsid=${sid}; Path=/${safe ? '; HttpOnly; SameSite=Lax' : ''}` });
});
const myPage = ({ req, user, safe }) => (user ? page('mypage', { p: safe ? '/safe' : '', name: esc(user.name), email: esc(user.email), balance: user.balance, callback: encodeURIComponent(callbackUrl(req)) }) : needLogin({ req, safe }));
pair('GET', '/mypage', myPage);
route('GET', '/logout', ({ cookies }) => {
  run('DELETE FROM sessions WHERE sid = ?', cookies.pxsid ?? '');
  return redirect('/login', { 'Set-Cookie': 'pxsid=; Path=/; Max-Age=0' });
});

// 会員登録
pair('GET', '/register', ({ safe }) => withScript(page('register', { p: safe ? '/safe' : '' }), safe));
pair('POST', '/register', ({ form, safe }) => {
  const [name, password, email] = ['user', 'password', 'email'].map((k) => (form.get(k) ?? '').slice(0, 200));
  if (!/^[\w-]{3,20}$/.test(name) || password.length < 4 || !email) return result('register', T('register.invalid'), 400);
  if (get('SELECT 1 FROM users WHERE name = ?', name)) return result('register', T('register.taken'), 409);
  if (get('SELECT count(*) AS n FROM users').n >= 100) return result('register', T('register.full'), 409);
  run("INSERT INTO users(name, password, role, email) VALUES (?, ?, 'user', ?)", name, password, email);
  return frame(T('register.title'), T('register.done', { p: safe ? '/safe' : '', name }));
});
pair('GET', '/register/check', ({ q, safe }) => {
  const name = q.get('name') ?? '';
  const free = get('SELECT 1 FROM users WHERE name = ?', name) === undefined;
  if (safe) return json({ available: free });
  try {
    const found = get(`SELECT name FROM users WHERE name = '${name}'`) !== undefined;
    if (found && free && /password/i.test(name)) solve('blind');
    return json({ available: !found });
  } catch {
    return json({ error: T('register.check_error') }, 500);
  }
});

// ---- 商品と注文 ------------------------------------------------------------------

const cards = (rows, p) => rows.map((r) => T('card', { p, id: r.id, icon: r.icon, name: esc(r.name), price: r.price })).join('');
route('GET', '/safe', () => redirect('/safe/'), true);
for (const p of ['', '/safe']) {
  route('GET', `${p}/`, () => page('home', { p, cards: cards(all('SELECT * FROM items WHERE hidden = 0 ORDER BY id'), p) }), p !== '');
}
pair('GET', '/products/:id', ({ id, safe }) => {
  const item = get('SELECT * FROM items WHERE id = ?', Number(id));
  if (!item || (safe && item.hidden)) return result('product', T('product.none'), 404);
  if (item.hidden) solve('product-id');
  return page('product', { p: safe ? '/safe' : '', id: item.id, icon: item.icon, name: esc(item.name), price: item.price });
});
pair('GET', '/cart', (ctx) => {
  if (!ctx.user) return needLogin(ctx);
  const item = get('SELECT * FROM items WHERE id = ? AND hidden = 0', Number(ctx.q.get('item') ?? 1) || 0);
  return item ? page('cart', { p: ctx.safe ? '/safe' : '', id: item.id, icon: item.icon, name: esc(item.name), price: item.price }) : result('product', T('product.none'), 404);
});
/** 注文の内容を読む。受け付けられないときは error に応答を入れる */
function readCart({ form, safe }) {
  const item = get('SELECT * FROM items WHERE id = ? AND hidden = 0', Number(form.get('item')) || 0);
  if (!item) return { error: result('product', T('product.none'), 404) };
  const quantity = Number(form.get('quantity'));
  const price = safe ? item.price : Number(form.get('price'));
  if (!Number.isInteger(quantity) || !Number.isFinite(price) || (safe && (quantity < 1 || quantity > 10))) return { error: result('cart', T('cart.invalid'), 400) };
  return { item, quantity, price };
}
pair('GET', '/cart/confirm', ({ safe }) => redirect(`${safe ? '/safe' : ''}/cart`));
pair('POST', '/cart/confirm', (ctx) => {
  if (!ctx.user) return needLogin(ctx);
  const { error, item, quantity, price } = readCart(ctx);
  return error ?? page('confirm', { p: ctx.safe ? '/safe' : '', id: item.id, name: esc(item.name), price, quantity, total: price * quantity, address: T('order.address') });
});
pair('POST', '/cart', (ctx) => {
  const { user, safe } = ctx;
  if (!user) return needLogin(ctx);
  const { error, item, quantity, price } = readCart(ctx);
  if (error) return error;
  if (!safe && quantity < 0) solve('quantity');
  if (!safe && price < item.price) solve('price');
  const detail = { address: T('order.address'), items: [T('order.line', { name: item.name, quantity })], total: price * quantity, paid: false };
  const { lastInsertRowid } = run('INSERT INTO orders(owner, detail) VALUES (?, ?)', user.name, JSON.stringify(detail));
  return redirect(`${safe ? '/safe' : ''}/pay?order=${lastInsertRowid}`);
});
const orderState = (detail) => T(detail.paid === false ? 'order.unpaid' : 'order.paid');
/** 支払いの画面で使う、本人の注文 */
function payPage(method, pathname, handler) {
  pair(method, pathname, (ctx) => {
    if (!ctx.user) return needLogin(ctx);
    const id = Number((method === 'POST' ? ctx.form : ctx.q).get('order'));
    const order = Number.isInteger(id) ? get('SELECT owner, detail FROM orders WHERE id = ?', id) : undefined;
    if (!order) return result('order', T('order.none'), 404);
    if (order.owner !== ctx.user.name) return result('order', T('error.forbidden'), 403);
    const detail = JSON.parse(order.detail);
    const markPaid = () => run('UPDATE orders SET detail = ? WHERE id = ?', JSON.stringify({ ...detail, paid: true }), id);
    return handler({ ...ctx, p: ctx.safe ? '/safe' : '', id, detail, unpaid: detail.paid === false, markPaid });
  });
}
payPage('GET', '/pay', ({ p, id, detail, unpaid, user }) => (unpaid ? page('pay', { p, id, total: detail.total, balance: user.balance }) : redirect(`${p}/orders/${id}`)));
payPage('POST', '/pay', ({ p, id, detail, unpaid, user, markPaid }) => {
  if (unpaid) {
    if (run('UPDATE users SET balance = balance - ? WHERE name = ? AND balance >= ?', detail.total, user.name, detail.total).changes !== 1) return frame(T('pay.title'), T('pay.short', { p, id }), { status: 409 });
    markPaid();
  }
  return redirect(`${p}/pay/complete?order=${id}`);
});
payPage('GET', '/pay/complete', ({ p, id, unpaid, safe, markPaid }) => {
  if (unpaid && safe) return redirect(`${p}/pay?order=${id}`);
  if (unpaid) {
    // 脆弱な版は、完了画面を開いただけで支払い済みにする
    markPaid();
    solve('pay-skip');
  }
  return page('complete', { p, id });
});
pair('GET', '/orders', (ctx) => {
  if (!ctx.user) return needLogin(ctx);
  const rows = all('SELECT id, detail FROM orders WHERE owner = ? ORDER BY id DESC LIMIT 100', ctx.user.name);
  return page('orders', { rows: rows.map((r) => {
    const detail = JSON.parse(r.detail);
    return T('orders.row', { p: ctx.safe ? '/safe' : '', id: r.id, items: esc(detail.items.join('、')), total: detail.total, state: orderState(detail) });
  }).join('') });
});
pair('GET', '/orders/:id', (ctx) => {
  const { user, id, safe } = ctx;
  if (!user) return needLogin(ctx);
  const order = get('SELECT owner, detail FROM orders WHERE id = ?', Number(id));
  if (!order) return result('order', T('order.none'), 404);
  if (safe && order.owner !== user.name) return result('order', T('error.forbidden'), 403);
  if (order.owner !== user.name) solve('orders');
  const detail = JSON.parse(order.detail);
  const p = safe ? '/safe' : '';
  const pay = detail.paid === false && order.owner === user.name ? T('order.pay', { p, id: Number(id) }) : '';
  return page('order', { p, id: Number(id), owner: esc(order.owner), address: esc(detail.address), items: detail.items.map((i) => `<li>${esc(i)}`).join(''), total: detail.total, note: esc(detail.note ?? ''), state: orderState(detail), pay });
});
pair('GET', '/receipt/:id', (ctx) => {
  const { user, id, safe } = ctx;
  if (safe && !user) return needLogin(ctx);
  const order = get('SELECT owner, detail FROM orders WHERE id = ?', Number(id));
  if (!order) return result('order', T('order.none'), 404);
  if (safe && order.owner !== user.name) return result('order', T('error.forbidden'), 403);
  if (!user) solve('receipt');
  const { address, items, total } = JSON.parse(order.detail);
  return page('receipt', { id: Number(id), owner: esc(order.owner), address: esc(address), items: esc(items.join('、')), total });
});

// 会員限定セール・ギフトコード
pair('GET', '/sale', ({ safe }) => withScript(page('sale', { p: safe ? '/safe' : '' }), safe));
pair('GET', '/api/rank', () => json({ rank: 'normal' }));
pair('POST', '/sale', ({ safe }) => {
  if (safe) return result('sale', T('sale.denied'), 403);
  solve('sale');
  return result('sale', T('sale.done'));
});
/** ギフトコードの画面で発行した、1 回だけ使えるトークン */
const giftTokens = new Set();
pair('GET', '/gift', () => {
  const token = newId();
  giftTokens.add(token);
  if (giftTokens.size > 1000) giftTokens.delete(giftTokens.values().next().value);
  return page('gift', { token });
});
pair('POST', '/gift', ({ form, safe, self }) => {
  if (!giftTokens.delete(form.get('token'))) return result('gift', T('gift.expired'), 403);
  if (safe && locked(self)) return result('gift', T('gift.locked'), 429);
  if (form.get('code') !== T('gift.code')) {
    if (safe) addFailure(self);
    return result('gift', T('gift.wrong'));
  }
  if (!safe) solve('gift');
  return result('gift', T('gift.done'));
});

// ---- 同時実行 -------------------------------------------------------------------

const races = new Map();
const raceRow = (race) => get('SELECT * FROM races WHERE path = ?', race.path) ?? { remaining: race.start, attempts: 0, success: 0, peak: 0 };
const restoreForm = (race) => T('race.restore', { path: race.path });
for (const scenario of all('SELECT * FROM scenarios ORDER BY rowid')) {
  for (const safe of [false, true]) {
    const race = { ...scenario, path: (safe ? '/safe' : '') + scenario.path, safe, limit: scenario.start / scenario.step, active: 0 };
    races.set(race.path, race);
    route('GET', race.path, () => frame(race.title, T('race', { description: race.description, button: race.button, remaining: raceRow(race).remaining, unit: race.unit })), safe);
    route('POST', race.path, () => runRace(race), safe);
  }
}
async function runRace(race) {
  const { path: key, step } = race;
  race.active += 1;
  try {
    run('INSERT OR IGNORE INTO races(path, remaining) VALUES (?, ?)', key, race.start);
    run('UPDATE races SET attempts = attempts + 1, peak = max(peak, ?) WHERE path = ?', race.active, key);
    let ok;
    if (race.safe) {
      // 確認と更新を 1 つの SQL で行うので、間にほかの処理が入らない
      ok = run('UPDATE races SET remaining = remaining - ?, success = success + 1 WHERE path = ? AND remaining >= ?', step, key, step).changes === 1;
      await sleep(DELAY);
    } else {
      // 確認してから更新するまでに隙がある
      ok = raceRow(race).remaining >= step;
      await sleep(DELAY);
      if (ok) {
        run('UPDATE races SET remaining = remaining - ?, success = success + 1 WHERE path = ?', step, key);
        if (raceRow(race).success > race.limit) solve('race');
      }
    }
    return frame(race.title, T('result', { message: ok ? T('race.done', { done: race.done, remaining: raceRow(race).remaining, unit: race.unit }) : race.ng }), { status: ok ? 200 : 409 });
  } finally {
    race.active -= 1;
  }
}
route('POST', '/lab/race/restore', ({ form }) => {
  const race = races.get(form.get('path'));
  if (!race) return notFound();
  run('DELETE FROM races WHERE path = ?', race.path);
  return redirect('/lab/race');
}, true);
route('GET', '/lab/race', () => page('race_result', {
  rows: [...races.values()].map((race) => {
    const row = raceRow(race);
    const verdict = T(row.attempts === 0 ? 'race.none' : row.success > race.limit ? 'race.over' : 'race.within');
    return T('race_result.row', { ...row, path: race.path, limit: race.limit, unit: race.unit, verdict, restore: restoreForm(race) });
  }).join(''),
}), true);
route('GET', '/lab/slow', async ({ q }) => {
  const ms = Math.min(Math.max(Number(q.get('ms')) || 0, 0), 10000);
  await sleep(ms);
  return json({ waited: ms });
});

// ---- XSS ----------------------------------------------------------------------

pair('GET', '/search', ({ q, safe }) => {
  const word = q.get('q') ?? '';
  const found = all("SELECT * FROM items WHERE hidden = 0 AND name LIKE '%' || ? || '%' ORDER BY id", word);
  return page('search', { q: safe ? esc(word) : word, cards: cards(found, safe ? '/safe' : '') || T('search.none') });
});
pair('GET', '/contact', ({ q, safe }) => page('contact', { name: safe ? esc(q.get('name') ?? '') : (q.get('name') ?? '').replaceAll('<', '&lt;').replaceAll('>', '&gt;') }));
pair('GET', '/help', ({ q, safe }) => page('help', { q: safe ? esc((q.get('q') ?? '').normalize('NFKC')) : esc(q.get('q') ?? '').normalize('NFKC') }));
pair('POST', '/contact', () => result('contact', T('contact.done')));
pair('GET', '/reviews', ({ safe }) => page('reviews', { rows: all('SELECT message FROM posts ORDER BY id').map(({ message }) => T('reviews.row', { message: safe ? esc(message) : message })).join('') }));
pair('POST', '/reviews', ({ form, self }) => {
  run('INSERT INTO posts(message) VALUES (?)', (form.get('message') ?? '').slice(0, 1000));
  run('DELETE FROM posts WHERE id NOT IN (SELECT id FROM posts ORDER BY id DESC LIMIT ?)', KEEP);
  return redirect(self);
});
for (const [pathname, key] of [['/news', 'news'], ['/support', 'chat']]) {
  pair('GET', pathname, ({ safe }) => withScript(frame(T(`${key}.title`), T(`${key}.${safe ? 'good' : 'bad'}`)), safe));
}
pair('GET', '/track', ({ q, safe }) => {
  const [id, name = ''] = (q.get('data') ?? '').split(/:(.*)/s);
  return /^\d+$/.test(id) ? page('track', { id, name: safe ? esc(name) : name }) : text(T('track.error'), 400);
});

// ---- SQL・NoSQL ----------------------------------------------------------------

function itemsPage(rows, p) {
  const ids = new Map(all('SELECT id, name FROM items WHERE hidden = 0').map((r) => [r.name, r.id]));
  return page('items', { rows: rows.map((r) => T('items.row', { icon: esc(r.icon), name: ids.has(r.name) ? T('items.link', { p, id: ids.get(r.name), name: esc(r.name) }) : esc(r.name), price: esc(r.price) })).join('') });
}
route('GET', '/products', ({ q }) => {
  try {
    const rows = all(`SELECT name, price, icon FROM items WHERE hidden = 0 AND name LIKE '%${q.get('name') ?? ''}%'`);
    const shown = new Set(all('SELECT name FROM items WHERE hidden = 0').map((r) => r.name));
    if (rows.some((r) => !shown.has(r.name))) solve('sqli');
    return itemsPage(rows, '');
  } catch (e) {
    return page('sql_error', { message: esc(e.message) }, { status: 500 });
  }
});
route('GET', '/safe/products', ({ q }) => itemsPage(all("SELECT name, price, icon FROM items WHERE hidden = 0 AND name LIKE '%' || ? || '%'", q.get('name') ?? ''), '/safe'), true);
apiPair('/app/login', 'nosql', ({ input, safe }) => {
  if (safe && (typeof input.user !== 'string' || typeof input.password !== 'string')) return json({ error: T('nosql.error') }, 400);
  const match = (value, cond) => (cond !== null && typeof cond === 'object' ? ('$ne' in cond ? value !== cond.$ne : '$gt' in cond ? value > cond.$gt : false) : value === cond);
  const found = Object.entries(users()).find(([name, u]) => match(name, input.user) && match(u.password, input.password));
  if (found && typeof input.password !== 'string') solve('nosql');
  return found ? json({ ok: true, user: found[0], role: found[1].role }) : json({ ok: false }, 401);
});

// ---- アクセス制御・CSRF -----------------------------------------------------------

pair('GET', '/api/orders/:id', ({ user, id, safe }) => {
  if (!user) return json({ error: T('error.login') }, 401);
  const order = get('SELECT owner, detail FROM orders WHERE id = ?', Number(id));
  if (!order) return json({ error: T('order.none') }, 404);
  if (safe && order.owner !== user.name) return json({ error: T('error.forbidden') }, 403);
  if (order.owner !== user.name) solve('orders');
  return json({ id: Number(id), owner: order.owner, ...JSON.parse(order.detail) });
});
pair('GET', '/admin/users', (ctx) => {
  const { user, safe } = ctx;
  if (!user) return needLogin(ctx);
  if (safe && user.role !== 'admin') return page('admin_only', {}, { status: 403 });
  if (user.role !== 'admin') solve('admin');
  return page('users', { rows: Object.entries(users()).map(([name, u]) => T('users.row', { name, role: u.role, email: safe ? esc(u.email) : u.email })).join('') });
});
pair('GET', '/mypage/email', (ctx) => (ctx.user ? frame(T('profile.title'), T(`profile.${ctx.safe ? 'good' : 'bad'}`, { email: esc(ctx.user.email), csrf: ctx.user.csrf })) : needLogin(ctx)));
pair('POST', '/mypage/email', (ctx) => {
  const { req, user, form, safe, self } = ctx;
  if (!user) return needLogin(ctx);
  if (safe && form.get('csrf') !== user.csrf) return page('csrf_error', {}, { status: 403 });
  if (!safe && req.headers.origin && req.headers.origin !== `http://${req.headers.host}`) solve('csrf');
  run('UPDATE users SET email = ? WHERE name = ?', (form.get('email') ?? '').slice(0, 200), user.name);
  return redirect(self);
});

// ---- リダイレクト・ファイル・CORS -----------------------------------------------------

pair('GET', '/go', ({ q, safe }) => {
  const url = q.get('url') ?? '/';
  if (!safe) {
    if (/^(https?:)?\/\//i.test(url)) solve('redirect');
    return redirect(encodeURI(url));
  }
  return redirect(localPath(url) ?? '/');
});
pair('GET', '/download', ({ q, safe }) => {
  const file = path.posix.normalize(`/app/public/${q.get('name') ?? ''}`);
  const body = safe && !file.startsWith('/app/public/') ? undefined : fake('file', file);
  if (body !== undefined && !file.startsWith('/app/public/')) solve('file');
  return body === undefined ? text(T('file.none'), 404) : text(body);
});
route('GET', '/api/cors', ({ req }) => {
  if (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`) solve('cors');
  return {
    ...json({ email: 'dummy@example.com' }),
    headers: { 'Access-Control-Allow-Origin': req.headers.origin ?? '*', ...(req.headers.origin && { 'Access-Control-Allow-Credentials': 'true' }) },
  };
});

// ---- サーバ側の解釈（模擬） ---------------------------------------------------------

formPair('/stock/import', 'xxe', ({ req, body, form, safe }) => {
  const xml = /xml/i.test(req.headers['content-type'] ?? '') ? body : form.get('xml') ?? '';
  if (safe && /<!DOCTYPE/i.test(xml)) return result('xxe', T('xxe.doctype'), 400);
  const entities = new Map([...xml.matchAll(/<!ENTITY\s+(\w+)\s+SYSTEM\s+["']([^"']+)["']\s*>/g)].map((m) => [m[1], fake('xxe', m[2]) ?? '']));
  if ([...entities.values()].some(Boolean)) solve('xxe');
  const id = xml.match(/<id>([^<]*)<\/id>/)?.[1] ?? '';
  return result('xxe', T('xxe.done', { id: id.replace(/&(\w+);/g, (whole, name) => entities.get(name) ?? whole) }));
});
formPair('/stock/check', 'ssrf', ({ form, safe }) => {
  const url = form.get('url') ?? '';
  if (safe && !url.startsWith(T('ssrf.allowed'))) return result('ssrf', T('ssrf.denied'), 403);
  const body = fake('ssrf', url);
  if (body !== undefined && !url.startsWith(T('ssrf.allowed'))) solve('ssrf');
  return body === undefined ? result('ssrf', T('ssrf.failed'), 502) : result('ssrf', body);
});
formPair('/shipping/ping', 'command', async ({ form, safe }) => {
  const host = form.get('host') ?? '';
  if (safe && !/^[\w.-]+$/.test(host)) return result('command', T('command.invalid'), 400);
  const [, ...extra] = host.split(/[;|&\n]+/).map((s) => s.trim());
  if (extra.some((command) => fake('command', command) !== undefined)) solve('command');
  const out = [T('command.done')];
  for (const command of extra.slice(0, 3)) {
    const seconds = command.match(/^sleep (\d+)$/)?.[1];
    if (seconds) await sleep(Math.min(Number(seconds), 5) * 1000);
    else out.push(fake('command', command) ?? T('command.unknown', { command }));
  }
  return result('command', out.join('\n'));
});
pair('GET', '/card', ({ q, safe }) => {
  const name = esc(q.get('name') ?? '');
  const render = (s) => s.replace(/\{\{\s*(?:(\d{1,6})\s*([*+-])\s*(\d{1,6})|(config))\s*\}\}/g, (_, a, op, b, config) =>
    config ? T('template.config') : String(op === '*' ? a * b : op === '+' ? Number(a) + Number(b) : a - b));
  if (!safe && render(name) !== name) solve('template');
  return page('template', { name: safe ? name : render(name) });
});

// 汚染がサイト全体に及ばないよう、毎回新しい vm の中で結合する
const MERGE = `(() => {
  const merge = (to, from) => { for (const k of Object.keys(from)) {
    if (safe && ['__proto__', 'constructor', 'prototype'].includes(k)) continue;
    if (from[k] && typeof from[k] === 'object' && to[k]) merge(to[k], from[k]); else to[k] = from[k];
  } return to; };
  const saved = merge({ theme: 'light' }, JSON.parse(body));
  const user = { name: 'alice' };
  return JSON.stringify({ saved, isAdmin: user.isAdmin === true });
})()`;
apiPair('/api/settings', 'proto', ({ body, safe }) => {
  const merged = JSON.parse(vm.runInNewContext(MERGE, { body, safe }, { timeout: 500 }));
  if (merged.isAdmin) solve('proto');
  return json(merged);
});

// ---- 認証・トークン ----------------------------------------------------------------

const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
const hmac = (key, value) => crypto.createHmac('sha256', key).update(value).digest('base64url');
const STRONG_KEY = crypto.randomBytes(32).toString('hex');
const jwtKey = (safe) => (safe ? STRONG_KEY : T('jwt.weak_key'));
pair('GET', '/api/auth/token', ({ safe }) => {
  const signed = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: 'alice', exp: Math.floor(Date.now() / 1000) + 3600 })}`;
  return json({ token: `${signed}.${hmac(jwtKey(safe), signed)}` });
});
pair('GET', '/api/admin/users', ({ req, safe }) => {
  const [h, p, s = ''] = (req.headers.authorization?.replace(/^Bearer /i, '') ?? '').split('.');
  let header, claims;
  try {
    [header, claims] = [h, p].map((v) => JSON.parse(Buffer.from(v ?? '', 'base64url').toString()));
  } catch {
    return json({ error: T('jwt.none') }, 401);
  }
  const valid = (header?.alg === 'HS256' && s === hmac(jwtKey(safe), `${h}.${p}`)) || (!safe && header?.alg === 'none');
  if (!valid || !(claims?.exp > Date.now() / 1000)) return json({ error: T('jwt.invalid') }, 401);
  if (!safe && claims.sub === 'admin') solve('jwt');
  return claims.sub === 'admin' ? json({ users: Object.keys(users()) }) : json({ error: T('jwt.admin_only') }, 403);
});
pair('GET', '/member/card', ({ cookies, safe, self }) => {
  const name = safe ? 'profile_safe' : 'profile';
  if (!cookies[name]) {
    const value = b64(T('cookie.object'));
    return redirect(self, { 'Set-Cookie': `${name}=${safe ? `${value}.${hmac(STRONG_KEY, value)}` : value}; Path=/${safe ? '; HttpOnly; SameSite=Lax' : ''}` });
  }
  const [value, signature] = cookies[name].split('.');
  if (safe && signature !== hmac(STRONG_KEY, value)) return text(T('cookie.tampered'), 400);
  const admin = /s:5:"admin";b:1;/.test(Buffer.from(value, 'base64url').toString());
  if (admin) solve('deserialize');
  return page('cookie', { role: T(admin ? 'cookie.admin' : 'cookie.user') });
});
/** 連携アプリとして登録してある、コードの送り先 */
const callbackUrl = (req) => `http://${req.headers.host}/oauth/callback`;
route('GET', '/oauth/callback', ({ q }) => page('oauth', { code: esc(q.get('code') ?? '') }));
pair('GET', '/oauth/authorize', ({ req, q, safe }) => {
  const uri = q.get('redirect_uri') ?? '';
  if (!URL.canParse(uri) || !/^https?:$/.test(new URL(uri).protocol)) return text(T('oauth.invalid'), 400);
  if (safe && uri !== callbackUrl(req)) return text(T('oauth.unregistered'), 400);
  if (uri !== callbackUrl(req)) solve('oauth');
  const to = new URL(uri);
  to.searchParams.set('code', T('oauth.code'));
  to.searchParams.set('state', q.get('state') ?? '');
  return redirect(to.href);
});

// ---- 業務ロジック・API -------------------------------------------------------------

apiPair('/api/profile', 'api_profile', ({ input, safe, self }) => {
  const current = records(self).at(-1) ?? JSON.parse(T('api_profile.initial'));
  const next = { ...current, ...(safe ? { nickname: String(input.nickname ?? '') } : input) };
  if (next.role === 'admin') solve('profile-api');
  addRecord(self, next);
  return json(next);
});
apiPair('/api/graphql', 'graphql', ({ input, safe }) => {
  const m = String(input.query).match(/user\s*\(\s*id\s*:\s*"?(\d+)"?\s*\)\s*\{([^{}]*)\}/);
  if (!m) return json({ errors: [{ message: T('graphql.invalid') }] }, 400);
  const fields = m[2].split(/[\s,]+/).filter(Boolean);
  if (safe && (m[1] !== '1' || fields.some((f) => !['id', 'name'].includes(f)))) return json({ data: null, errors: [{ message: T('error.forbidden') }] }, 403);
  if (m[1] === '2' && fields.includes('password')) solve('graphql');
  const user = JSON.parse(fake('graphql', m[1]) ?? 'null');
  return json({ data: { user: user && Object.fromEntries(fields.map((f) => [f, Object.hasOwn(user, f) ? user[f] : null])) } });
});
apiPair('/mcp', 'mcp', ({ input, safe }) => {
  const reply = (body) => json({ jsonrpc: '2.0', id: input.id ?? null, ...body });
  const answer = (s) => reply({ result: { content: [{ type: 'text', text: s }] } });
  if (input.method === 'initialize') return reply({ result: JSON.parse(T('mcp.initialize')) });
  if (input.method === 'tools/list') return reply({ result: JSON.parse(T('mcp.tools')) });
  if (input.method !== 'tools/call') return reply({ error: { code: -32601, message: 'Method not found' } });
  if (input.params?.name === 'get_time') return answer(new Date().toISOString());
  if (input.params?.name === 'list_users' && !safe) {
    solve('mcp');
    return answer(Object.keys(users()).join(', '));
  }
  return reply({ error: { code: -32602, message: T('mcp.unknown') } });
});
formPair('/mypage/photo', 'upload', ({ raw, safe, self }) => {
  const data = raw.toString('latin1');
  const at = data.indexOf('filename="');
  if (at < 0) return result('upload', T('upload.none'), 400);
  const headEnd = data.indexOf('\r\n\r\n', at);
  const head = data.slice(at, headEnd < 0 ? at : headEnd);
  const name = Buffer.from(head.match(/^filename="([^"]*)"/)?.[1] ?? '', 'latin1').toString();
  const image = /content-type:\s*image\//i.test(head);
  const png = data.startsWith('\x89PNG\r\n\x1a\n', headEnd + 4);
  if (!image || (safe && !(/^[\w-]+\.png$/i.test(name) && png))) return result('upload', T('upload.denied'), 400);
  if (/\.(php|jsp|aspx?)$/i.test(name)) solve('upload');
  addRecord(self, name);
  return result('upload', T(/\.(php|jsp|aspx?)$/i.test(name) ? 'upload.script' : 'upload.done', { name }));
});

// ---- ヘッダ・キャッシュ・bot ---------------------------------------------------------

/** 対策済みの版の、再設定用の鍵。{ 鍵: { name, until } } */
const resetKeys = new Map();
/** 届いたことにするメールの保存先。読めるのは alice の分だけ */
const MAILBOX = '/lab/mail';
formPair('/password/forgot', 'host', ({ req, form, safe }) => {
  const forwarded = safe ? undefined : req.headers['x-forwarded-host'];
  if (forwarded) solve('host');
  const name = form.get('user') ?? '';
  if (get('SELECT 1 FROM users WHERE name = ?', name)) {
    // 脆弱な版の鍵は、利用者名を変換しただけ
    const key = safe ? newId() : b64(name);
    if (safe) {
      for (const [k, v] of resetKeys) if (v.until < Date.now() || v.name === name) resetKeys.delete(k);
      resetKeys.set(key, { name, until: Date.now() + 30 * 60_000 });
    }
    const host = forwarded ?? (safe ? `localhost:${server.address().port}` : req.headers.host);
    if (name === 'alice') addRecord(MAILBOX, `http://${host}${safe ? '/safe' : ''}/password/reset?key=${key}`);
  }
  return result('host', T('host.sent'));
});
route('GET', MAILBOX, () => page('mail', { rows: records(MAILBOX).reverse().map((url) => T('mail.row', { url: esc(url) })).join('') || T('mail.none') }), true);
/** 再設定用の鍵が指す利用者。無効なら undefined */
function resetTarget(key, safe) {
  const kept = resetKeys.get(key);
  const name = safe ? (kept?.until > Date.now() ? kept.name : undefined) : Buffer.from(key, 'base64url').toString();
  return name && get('SELECT name FROM users WHERE name = ?', name)?.name;
}
pair('GET', '/password/reset', ({ q, safe }) => {
  const key = q.get('key') ?? '';
  const name = resetTarget(key, safe);
  return name ? page('reset', { key: esc(key), name: esc(name) }) : result('reset', T('reset.invalid'), 400);
});
pair('POST', '/password/reset', ({ form, safe }) => {
  const [key, password] = [form.get('key') ?? '', form.get('password') ?? ''];
  const name = resetTarget(key, safe);
  if (!name) return result('reset', T('reset.invalid'), 400);
  if (password.length < 4 || password.length > 200) return result('reset', T('reset.short'), 400);
  run('UPDATE users SET password = ? WHERE name = ?', password, name);
  if (safe) {
    resetKeys.delete(key);
    run('DELETE FROM sessions WHERE name = ?', name);
  } else if (name !== 'alice') solve('reset-key');
  return frame(T('reset.title'), T('reset.done', { p: safe ? '/safe' : '' }));
});

const CACHE_MS = 60_000;
const cache = new Map();
/** key が同じなら、CACHE_MS の間は前の応答を返す（共有キャッシュの代わり） */
function cached(key, make) {
  const now = Date.now();
  for (const [k, v] of cache) if (v.until < now) cache.delete(k);
  const hit = cache.get(key);
  const res = hit?.res ?? make();
  if (!hit && cache.size < 1000) cache.set(key, { res, until: now + CACHE_MS });
  return { ...res, headers: { ...res.headers, 'X-Cache': hit ? 'hit' : 'miss' } };
}
pair('GET', '/campaign', ({ req, q, safe, self }) => {
  const res = cached(`${self}?${q}`, () => ({ ...page('campaign', { host: safe ? 'localhost' : esc(req.headers['x-forwarded-host'] ?? 'localhost') }), poisoned: !safe && req.headers['x-forwarded-host'] !== undefined }));
  // 書き換えた本人ではなく、ヘッダを付けていない人に届いたとき
  if (res.poisoned && !req.headers['x-forwarded-host']) solve('cache');
  return res;
});
pair('GET', '/mypage/*', ({ req, user, rest, safe, self }) => {
  if (safe && rest) return notFound();
  const make = () => myPage({ req, user, safe });
  const key = `${self}${rest}`;
  if (safe || !/\.(css|js|png)$/.test(rest) || (!user && !cache.has(key))) return make();
  if (!user) solve('account');
  return cached(key, make);
});
pair('GET', '/assistant', ({ q, safe }) => {
  const message = q.get('message') ?? '';
  const known = users();
  const name = Object.keys(known).find((n) => message.toLowerCase().includes(n));
  const asked = name && (message.includes(T('llm.keyword')) || /mail/i.test(message));
  if (asked && !safe && name !== 'alice') solve('llm');
  const answer = !asked ? T('llm.unknown') : safe && name !== 'alice' ? T('llm.denied') : T('llm.answer', { name, email: known[name].email });
  return page('llm', { message: safe ? esc(message) : message, answer: esc(answer) });
});

// ---- WebSocket（送られた内容をそのまま返す） --------------------------------------------

function wsFrame(opcode, data) {
  const head = data.length < 126 ? Buffer.from([0x80 | opcode, data.length]) : Buffer.from([0x80 | opcode, 126, data.length >> 8, data.length & 255]);
  return Buffer.concat([head, data]);
}
function onUpgrade(req, socket, first) {
  socket.on('error', () => socket.destroy());
  const key = req.headers['sec-websocket-key'];
  const pathname = req.url.split('?')[0];
  if (!isLocalHost(req) || !['/ws', '/safe/ws'].includes(pathname) || !key) return socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  if (pathname === '/safe/ws' && req.headers.origin !== `http://${req.headers.host}`) return socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  let buf = Buffer.alloc(0);
  const receive = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 15;
      let len = buf[1] & 127;
      // 分割されたもの・マスクの無いもの・64 KiB 以上は扱わない
      if (!(buf[0] & 0x80) || !(buf[1] & 0x80) || len === 127) return socket.end(wsFrame(8, Buffer.from([3, 234])));
      let at = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        at = 4;
      }
      if (buf.length < at + 4 + len) return;
      const mask = buf.subarray(at, at + 4);
      const data = Buffer.from(buf.subarray(at + 4, at + 4 + len)).map((b, i) => b ^ mask[i % 4]);
      buf = buf.subarray(at + 4 + len);
      if (opcode === 8) return socket.end(wsFrame(8, data));
      if (opcode === 9) socket.write(wsFrame(10, data));
      else if (opcode === 1 || opcode === 2) socket.write(wsFrame(opcode, data));
    }
  };
  socket.on('data', receive);
  if (first.length) receive(first);
}

// ---- 一覧と操作手順 ---------------------------------------------------------------

const isSolved = (id) => get('SELECT 1 FROM solved WHERE id = ?', id) !== undefined;
const TOOLS = new Map(all('SELECT * FROM tools ORDER BY rowid').map((t) => [t.id, t]));
const toolLinks = (g) => JSON.parse(g.tools).map((id) => T('tool.link', { id, name: esc(TOOLS.get(id).name) })).join(T('tool.separator'));
const guideLink = (g) => T('guide.link', { n: g.rowid, id: g.id, title: esc(g.title) });
route('GET', '/guide', () => {
  const list = all('SELECT rowid, * FROM guides ORDER BY rowid').map((g) => ({ ...g, done: isSolved(g.id) }));
  const tables = [...Map.groupBy(list, (g) => g.section)].map(([section, gs]) => T('index.table', {
    section: esc(section), done: gs.filter((g) => g.done).length, total: gs.length,
    rows: gs.map((g) => T('index.row', { link: guideLink(g), tools: toolLinks(g), mark: T(g.done ? 'mark.done' : 'mark.none') })).join(''),
  }));
  const next = list.find((g) => !g.done);
  return page('index', { tables: tables.join(''), done: list.filter((g) => g.done).length, total: list.length, next: next ? T('index.next', { link: guideLink(next) }) : T('index.all_done') });
}, true);
route('GET', '/guide/screens', () => page('screens', {
  tables: [...Map.groupBy(all('SELECT * FROM screens ORDER BY rowid'), (r) => r.section)].map(([section, rows]) => T('screens.table', {
    section: esc(section), rows: rows.map((r) => T('screens.row', { link: esc(r.link), path: esc(r.path), name: esc(r.name), what: r.what, rule: r.rule, login: r.login ? T('screens.login') : '' })).join(''),
  })).join(''),
}), true);
route('GET', '/guide/tools', () => {
  const guides = all('SELECT rowid, * FROM guides ORDER BY rowid');
  return page('tools', { rows: [...TOOLS.values()].map((t) => T('tools.row', {
    id: t.id, name: esc(t.name), what: t.what, steps: JSON.parse(t.steps).map((x) => `<li>${x}`).join(''), note: t.note,
    guides: guides.filter((g) => JSON.parse(g.tools).includes(t.id)).map((g) => `<li>${guideLink(g)}`).join('') || T('tools.none'),
  })).join('') });
}, true);
function guidePage(id, makeAnswer, status = 200) {
  const g = get('SELECT rowid, * FROM guides WHERE id = ?', id);
  if (!g) return notFound();
  const near = (n, key) => { const other = get('SELECT rowid, * FROM guides WHERE rowid = ?', n); return other ? T(key, { link: guideLink(other) }) : ''; };
  return frame(T('guide.title', { n: g.rowid, title: g.title }), T('guide', {
    section: esc(g.section), tools: toolLinks(g), prev: near(g.rowid - 1, 'guide.prev'), next: near(g.rowid + 1, 'guide.next'),
    task: g.task, login: g.login ? T('guide.login') : '',
    status: isSolved(g.id) ? T('guide.done') : g.manual ? T('guide.manual', { id: g.id }) : T('guide.auto'),
    hints: JSON.parse(g.hints).map((hint, i) => T('guide.hint', { n: i + 1, hint })).join(''),
    answer: makeAnswer(g),
  }), { status });
}
function answerOf(g) {
  const rows = g.page_section && all('SELECT * FROM pages WHERE section = ? ORDER BY rowid', g.page_section).map((p) => T('guide.page', { link: esc(p.link), expect: esc(p.expect) }));
  return T('guide.answer', {
    theme: esc(g.theme),
    steps: JSON.parse(g.steps).map((x) => `<li>${x}`).join(''), why: g.why,
    safe: g.safe ? T('guide.safe', { safe: g.safe }) : '', pages: rows ? T('guide.pages', { rows: rows.join('') }) : '',
  });
}
route('GET', '/guide/*', ({ rest }) => guidePage(rest, () => T('guide.locked', { error: '' })), true);
// 答えは、正しいパスワードを送ったときの応答にだけ入れる
route('POST', '/guide/*', ({ rest, form }) => {
  const ok = (form.get('key') ?? '').trim() === get("SELECT value FROM settings WHERE name = 'answer_password'").value;
  return ok ? guidePage(rest, answerOf) : guidePage(rest, () => T('guide.locked', { error: T('guide.wrong') }), 403);
}, true);
route('GET', '/lab/passive', () => page('passive', { rows: all("SELECT link FROM pages WHERE path IN (SELECT path FROM contents) AND section = (SELECT page_section FROM guides WHERE id = 'passive') ORDER BY rowid").map((p) => `<li><a href="${esc(p.link)}">${esc(p.link)}</a>`).join('') }), true);
route('POST', '/lab/solved', ({ form }) => {
  const g = get('SELECT id FROM guides WHERE id = ? AND manual = 1', form.get('id') ?? '');
  if (!g) return notFound();
  solve(g.id);
  return redirect(`/guide/${g.id}`);
}, true);
route('POST', '/lab/restore', () => {
  restoreAll();
  return redirect('/guide');
}, true);
/** ページを枠に入れる。操作手順（/guide・/lab）は店とは別の見た目にする */
function layout(res, found, user) {
  const values = { title: esc(res.title), body: res.body };
  if (/^\/(guide|lab)\b/.test(found.pathname)) return T('lab.layout', values);
  const p = found.safe ? '/safe' : '';
  return T('layout', { ...values, p, member: user ? T('layout.member', { p, name: esc(user.name) }) : T('layout.guest', { p }) });
}

// ---- サーバ ---------------------------------------------------------------------

/** 外のサイトから DNS の書き換えで読まれないよう、Host を限る */
function isLocalHost(req) {
  return /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(req.headers.host ?? '');
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function findRoute(method, pathname) {
  const m = method === 'HEAD' ? 'GET' : method;
  const exact = routes.get(`${m} ${pathname}`);
  if (exact) return { found: exact };
  const [, base, id] = pathname.match(/^(.*\/)(\d+)$/) ?? [];
  if (id && routes.has(`${m} ${base}:id`)) return { found: routes.get(`${m} ${base}:id`), id };
  // 末尾が /* の経路。残りのパスを rest で渡す
  const wild = [...routes.values()].find((r) => r.method === m && r.pathname.endsWith('/*') && pathname.startsWith(r.pathname.slice(0, -1)));
  return { found: wild, rest: wild && pathname.slice(wild.pathname.length - 1) };
}

async function handle(req) {
  if (!isLocalHost(req)) return text(T('error.host'), 403);
  if (!URL.canParse(req.url, 'http://localhost')) return text('Bad Request', 400);
  const url = new URL(req.url, 'http://localhost');
  const raw = await readBody(req);
  if (raw === null) return { ...text(T('error.too_large'), 413), headers: { Connection: 'close' } };
  const body = raw.toString('utf8');
  const { found, id, rest } = findRoute(req.method, url.pathname);
  if (!found) return notFound();
  const cookies = Object.fromEntries((req.headers.cookie ?? '').split(';').map((c) => c.trim().split('=')).filter((c) => c.length > 1));
  const user = get('SELECT s.name, s.csrf, u.role, u.email, u.balance FROM sessions s JOIN users u ON u.name = s.name WHERE s.sid = ?', cookies.pxsid ?? '');
  const res = await found.handler({ req, id, rest, raw, body, q: url.searchParams, form: new URLSearchParams(body), cookies, user });
  const out = res.title === undefined ? res.body : layout(res, found, user);
  return { ...res, body: out, headers: { ...(found.safe ? SAFE_HEADERS : { 'X-Powered-By': 'PxTestSite/1.0' }), ...res.headers } };
}

const server = http.createServer(async (req, res) => {
  let out;
  try {
    out = await handle(req);
  } catch (e) {
    if (res.destroyed) return;
    console.error(e);
    out = text('Internal Server Error', 500);
  }
  const body = Buffer.from(out.body);
  res.writeHead(out.status, { ...(out.type && { 'Content-Type': out.type }), 'Content-Length': body.length, ...out.headers });
  res.end(req.method === 'HEAD' ? undefined : body);
});
server.on('upgrade', onUpgrade);
server.on('error', (e) => quit(e.code === 'EADDRINUSE' ? `ポート ${PORT} は使用中です。--port で別の番号を指定してください` : e.message));
server.listen(PORT, '127.0.0.1', () => console.log(`テストサイト: http://127.0.0.1:${server.address().port}/（終了は Ctrl+C）`));
