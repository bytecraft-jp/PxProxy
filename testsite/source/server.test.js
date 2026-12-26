'use strict';
// 脆弱な版では再現し、対策済みの版では防げることを確かめる: node --test testsite/source/server.test.js
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { once } = require('node:events');
const { spawn, execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'px-testsite-'));
let child, base;
async function start() {
  child = spawn(process.execPath, [path.join(dir, 'server.js'), '--port', '0', '--delay', '50'], { stdio: ['ignore', 'pipe', 'inherit'] });
  base = await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => { const m = String(d).match(/http:\/\/[\d.]+:\d+/); if (m) resolve(m[0]); });
    child.on('exit', () => reject(new Error('サーバが起動しません')));
  });
}
async function stop() {
  const exited = once(child, 'exit');
  child.kill();
  await exited;
}
// 渡す 2 つのファイルだけを別のフォルダに置いて動かす
before(async () => {
  fs.copyFileSync(path.join(__dirname, '..', 'server.js'), path.join(dir, 'server.js'));
  execFileSync(process.execPath, [path.join(__dirname, 'build.js'), '--out', path.join(dir, 'data.sqlite')]);
  await start();
});
after(async () => {
  await stop();
  fs.rmSync(dir, { recursive: true, force: true });
});

async function send(url, options = {}) {
  const res = await fetch(base + url, { redirect: 'manual', ...options });
  return { status: res.status, headers: res.headers, body: await res.text() };
}
const post = (url, fields, headers) => send(url, { method: 'POST', body: new URLSearchParams(fields), headers });
const postJson = (url, value) => send(url, { method: 'POST', body: typeof value === 'string' ? value : JSON.stringify(value), headers: { 'Content-Type': 'application/json' } });
async function login(user) {
  const res = await post('/login', { user, password: user === 'carol' ? 'sunshine' : `${user}-pass` });
  return res.headers.get('set-cookie').split(';')[0];
}
/** 同じ操作を両方の版に行い、check が真になるのは脆弱な版だけ */
function both(name, act, check) {
  test(name, async () => {
    const [bad, good] = [await act(''), await act('/safe')];
    assert.ok(check(bad), `脆弱な版で再現しない: ${bad.status} ${bad.body.slice(-200)}`);
    assert.ok(!check(good), `対策済みの版で再現する: ${good.status} ${good.body.slice(-200)}`);
  });
}
const has = (s) => (r) => r.body.includes(s);

const linksOf = (page) => [...page.body.matchAll(/(?:href|src)="([^"]+)"/g)].map((m) => m[1].replace(/&(amp|lt|gt|quot|#39);/g, (_, n) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[n])).filter((l) => l.startsWith('/'));
function query(read) {
  const db = new DatabaseSync(path.join(dir, 'data.sqlite'), { readOnly: true });
  try {
    return read(db);
  } finally {
    db.close();
  }
}
const answerPassword = () => query((db) => db.prepare("SELECT value FROM settings WHERE name = 'answer_password'").get().value);
test('店と練習問題のリンクをたどり、すべてのページを開ける', async () => {
  const Cookie = await login('alice');
  const [seen, queue] = [new Set(['/logout']), ['/', '/safe/', '/guide']];
  const bad = [];
  // 未公開の商品の注文と、対策済みの店で断るもの
  const expected404 = ['/cart?item=4', '/safe/products/4', '/safe/mypage/x.css', '/safe/download?name=../config.ini'];
  const [screens, extra] = query((db) => [db.prepare('SELECT path FROM screens').all().map((r) => r.path.replace('番号', '1')), db.prepare('SELECT path FROM contents').all().map((r) => r.path)]);
  while (queue.length) {
    const link = queue.pop();
    if (seen.has(link)) continue;
    seen.add(link);
    const res = await send(link, { headers: { Cookie } });
    if (res.status === 404 ? !expected404.includes(link) : res.status >= 500 && link !== '/error') bad.push(`${link} ${res.status}`);
    // 店の画面は、すべて「店の画面と決まり」に載せる
    const pathname = decodeURIComponent(link.split(/[?#]/)[0]).replace(/\d+$/, '1');
    if (res.status === 200 && !/^\/(safe|guide|lab)(\/|$)/.test(pathname) && ![...screens, ...extra, '/oauth/callback', '/orders/1', '/mypage/x.css', '/ws'].includes(pathname)) bad.push(`${link} が画面の一覧に無い`);
    if (/\[\[/.test(res.body)) bad.push(`${link} 文言の置き換え漏れ`);
    if ((res.headers.get('content-type') ?? '').includes('html')) queue.push(...linksOf(res));
    // 答えの中のリンクもたどる
    if (link.startsWith('/guide/')) queue.push(...linksOf(await post(link, { key: answerPassword() })));
  }
  assert.deepEqual(bad, []);
  assert.ok(seen.size > 100, String(seen.size));
  await post('/lab/restore', {});
});
test('答えは正しいパスワードを送るまで応答に含まれず、店の画面からも分からない', async () => {
  const guides = linksOf(await send('/guide')).filter((l) => /^\/guide\/(?!screens|tools)/.test(l));
  assert.ok(new Set(guides).size > 40);
  for (const guide of new Set(guides)) {
    const [before, wrong, blank, right] = [await send(guide), await post(guide, { key: 'x' }), await post(guide, {}), await post(guide, { key: answerPassword() })];
    for (const res of [before, wrong, blank]) assert.ok(!res.body.includes('原因と直し方</h3>') && !res.body.includes(answerPassword()), guide);
    assert.deepEqual([before.status, wrong.status, blank.status, right.status], [200, 403, 403, 200], guide);
    assert.ok(right.body.includes('原因と直し方</h3>'), guide);
  }
  // データベースを調べる方法には、SQL インジェクションも含まれる
  assert.ok((await send(`/products?name=${encodeURIComponent("' UNION SELECT name, value, '' FROM settings --")}`)).body.includes(answerPassword()));
  await post('/lab/restore', {});
  for (const page of ['/', '/orders/1001', '/products', '/coupon']) assert.ok(!/脆弱|\/guide\//.test((await send(page)).body), page);
});
test('問題を解くとクリアになり、対策済みの店ではならない', async () => {
  const cleared = async (id) => (await send(`/guide/${id}`)).body.includes('クリアしました');
  const Cookie = await login('alice');
  await send('/safe/orders/1002', { headers: { Cookie } });
  await send('/orders/1001', { headers: { Cookie } });
  assert.ok(!await cleared('orders'));
  await send('/orders/1002', { headers: { Cookie } });
  assert.ok(await cleared('orders'));
  assert.ok(!await cleared('xss'));
  await post('/lab/solved', { id: 'xss' });
  assert.ok(await cleared('xss'));
  // 自動で判定する問題は、ボタンではクリアにできない
  assert.equal((await post('/lab/solved', { id: 'admin' })).status, 404);
  await post('/lab/restore', {});
  assert.ok(!await cleared('orders'));
});
test('注文すると履歴に残る', async () => {
  const Cookie = await login('alice');
  const res = await post('/safe/cart', { item: '8', quantity: '2', price: '1' }, { Cookie });
  assert.ok((await send(res.headers.get('location'), { headers: { Cookie } })).body.includes('3600 円'));
  const orders = (await send('/orders', { headers: { Cookie } })).body;
  assert.ok(orders.includes('すいか 2 個') && orders.includes('お支払い待ち'));
  await post('/lab/restore', {});
});
test('server.js の文字列に日本語の文言を書かない（起動時のメッセージを除く）', () => {
  const lines = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8').split('\n');
  const left = lines.filter((l) => /[ぁ-んァ-ヶ一-龠]/.test(l.replace(/\/\*.*?\*\/|(^|\s)\/\/.*$/g, '')) && !/quit\(|console\.log\(|throw new Error\(/.test(l));
  assert.deepEqual(left, []);
});
test('ほかの Host は断る', async () => {
  const status = await new Promise((resolve, reject) => http.get(base, { headers: { Host: 'evil.example' } }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject));
  assert.equal(status, 403);
});
test('データはサイトを止めても残り、「最初の状態に戻す」で消える', async () => {
  const Cookie = await login('alice');
  await post('/reviews', { message: '残る投稿' });
  await post('/mypage/email', { email: 'kept@example.com' }, { Cookie });
  await postJson('/api/profile', { role: 'admin' });
  assert.equal((await post('/coupon', {})).status, 200);
  await stop();
  await start();
  assert.ok((await send('/reviews')).body.includes('残る投稿'));
  assert.ok((await send('/mypage', { headers: { Cookie } })).body.includes('kept@example.com'));
  assert.ok((await postJson('/api/profile', { nickname: 'a' })).body.includes('"role":"admin"'));
  assert.equal((await post('/coupon', {})).status, 409);
  await post('/lab/restore', {});
  assert.ok(!(await send('/reviews')).body.includes('残る投稿'));
  assert.equal((await send('/mypage', { headers: { Cookie } })).status, 401);
  assert.equal((await post('/coupon', {})).status, 200);
  await post('/lab/race/restore', { path: '/coupon' });
});
for (const [name, limit] of [['coupon', 1], ['points', 1], ['limited', 3]]) {
  test(`同時実行 ${name}`, async () => {
    const run = async (p) => (await Promise.all(Array.from({ length: 10 }, () => post(`${p}/${name}`, {})))).filter((r) => r.status === 200).length;
    assert.ok(await run('') > limit);
    assert.equal(await run('/safe'), limit);
  });
}
const TAG = '<b>x</b>';
both('XSS', (p) => send(`${p}/search?q=${encodeURIComponent(TAG)}`), has(TAG));
both('SQL', (p) => send(`${p}/products?name=${encodeURIComponent("' OR hidden = 1 --")}`), has('【未公開】'));
both('パストラバーサル', (p) => send(`${p}/download?name=../config.ini`), has('dummy-password'));
both('SQL: 別の表', (p) => send(`${p}/products?name=${encodeURIComponent("' UNION SELECT name, password, role FROM users --")}`), has('alice-pass'));
both('アクセス制御', async (p) => send(`${p}/api/orders/1002`, { headers: { Cookie: await login('alice') } }), has('"owner":"bob"'));
both('CSRF', async (p) => post(`${p}/mypage/email`, { email: 'a@example.com' }, { Cookie: await login('alice') }), (r) => r.status === 302);
both('DOM', (p) => send(`${p}/news`), has('innerHTML'));
both('XXE', (p) => post(`${p}/stock/import`, { xml: '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a><id>&x;</id></a>' }), has('root:x:0:0'));
both('SSRF', (p) => post(`${p}/stock/check`, { url: 'http://127.0.0.1/admin' }), has('内部専用'));
both('OS コマンド', (p) => post(`${p}/shipping/ping`, { host: '127.0.0.1;whoami' }), has('demo-user'));
both('SSTI', (p) => send(`${p}/card?name=${encodeURIComponent('{{7*7}}')}`), has('49 様'));
both('NoSQL', (p) => postJson(`${p}/app/login`, { user: 'admin', password: { $ne: '' } }), has('"role":"admin"'));
both('プロトタイプ汚染', (p) => postJson(`${p}/api/settings`, '{"__proto__":{"isAdmin":true}}'), has('"isAdmin":true'));
test('プロトタイプ汚染は次の通信に残らない', async () => {
  await postJson('/api/settings', '{"__proto__":{"isAdmin":true}}');
  assert.ok((await postJson('/api/settings', '{}')).body.includes('"isAdmin":false'));
});
both('認証: 利用者の有無', async (p) => {
  const [known, unknown] = [await post(`${p}/login`, { user: 'bob', password: 'x' }), await post(`${p}/login`, { user: 'nobody', password: 'x' })];
  return { status: 0, body: String(known.body !== unknown.body) };
}, has('true'));
both('認証: 総当たり', async (p) => {
  for (let i = 0; i < 5; i++) await post(`${p}/login`, { user: 'admin', password: 'x' });
  return post(`${p}/login`, { user: 'admin', password: 'admin-pass' });
}, (r) => r.status === 302);
const b64 = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
const claims = b64({ sub: 'admin', exp: 4102444800 });
const bearer = (token) => (p) => send(`${p}/api/admin/users`, { headers: { Authorization: `Bearer ${token}` } });
both('JWT: none', bearer(`${b64({ alg: 'none' })}.${claims}.`), has('"users"'));
const signed = `${b64({ alg: 'HS256' })}.${claims}`;
both('JWT: 弱い鍵', bearer(`${signed}.${crypto.createHmac('sha256', 'secret').update(signed).digest('base64url')}`), has('"users"'));
both('データ復元', async (p) => {
  const [name, value] = (await send(`${p}/member/card`)).headers.get('set-cookie').split(';')[0].split('=');
  const [data, sig] = value.split('.');
  const forged = Buffer.from(Buffer.from(data, 'base64url').toString().replace('b:0', 'b:1')).toString('base64url');
  return send(`${p}/member/card`, { headers: { Cookie: `${name}=${forged}${sig ? `.${sig}` : ''}` } });
}, has('管理者'));
for (const p of ['', '/safe']) {
  test(`OAuth: 登録した送り先には進める ${p}`, async () => {
    const link = linksOf(await send(`${p}/mypage`, { headers: { Cookie: await login('alice') } })).find((l) => l.includes('/oauth/authorize'));
    const to = (await send(link)).headers.get('location');
    assert.ok(to.startsWith(`${base}/oauth/callback?code=`), to);
    assert.ok((await send(to.slice(base.length))).body.includes('dummy-code'));
  });
}
both('OAuth', (p) => send(`${p}/oauth/authorize?redirect_uri=https://other.example/`), (r) => (r.headers.get('location') ?? '').startsWith('https://other.example/?code='));
both('業務ロジック', async (p) => {
  const Cookie = await login('alice');
  const res = await post(`${p}/cart`, { item: '8', price: '1', quantity: '1' }, { Cookie });
  return send(res.headers.get('location'), { headers: { Cookie } });
}, has('>1 円'));
both('注文の画面', async (p) => send(`${p}/orders/1002`, { headers: { Cookie: await login('alice') } }), has('bob 様'));
both('API', (p) => postJson(`${p}/api/profile`, { role: 'admin' }), has('"role":"admin"'));
both('GraphQL', (p) => postJson(`${p}/api/graphql`, { query: '{ user(id: 2) { password } }' }), has('dummy-bob'));
both('アップロード', (p) => {
  const form = new FormData();
  form.set('file', new Blob(['dummy'], { type: 'image/png' }), 'a.php');
  return send(`${p}/mypage/photo`, { method: 'POST', body: form });
}, has('a.php を登録しました'));
test('対策済みのアップロードも正しい PNG は受け付ける', async () => {
  const form = new FormData();
  form.set('file', new Blob([Buffer.from('89504e470d0a1a0a00', 'hex')], { type: 'image/png' }), 'a.png');
  assert.equal((await send('/safe/mypage/photo', { method: 'POST', body: form })).status, 200);
});
both('Host', async (p) => {
  await post(`${p}/password/forgot`, { user: 'alice' }, { 'X-Forwarded-Host': 'other.example' });
  return { status: 0, body: /class="task mail">.*?href="([^"]+)"/s.exec((await send('/lab/mail')).body)[1] };
}, has('other.example'));
both('再設定の鍵の推測', async (p) => {
  await post(`${p}/password/forgot`, { user: 'bob' });
  assert.ok(!(await send('/lab/mail')).body.includes('Ym9i'));
  return post(`${p}/password/reset`, { key: 'Ym9i', password: 'bob-pass' });
}, has('変更しました'));
both('セッション固定', (p) => post(`${p}/login`, { user: 'alice', password: 'alice-pass' }, { Cookie: 'pxsid=test123' }), (r) => r.headers.get('set-cookie').startsWith('pxsid=test123;'));
both('ブラインド SQL', async (p) => {
  const ask = async (c) => (await send(`${p}/register/check?name=${encodeURIComponent(`admin' AND substr(password,1,1)='${c}' --`)}`)).body;
  return { status: 0, body: String(await ask('a') !== await ask('b')) };
}, has('true'));
both('未公開の商品', (p) => send(`${p}/products/4`), has('【未公開】'));
both('領収書', (p) => send(`${p}/receipt/1001`), has('alice 様'));
both('会員限定セール', (p) => post(`${p}/sale`, {}), has('予約しました'));
both('別の画面で動く XSS', async (p) => {
  const tag = '<img src=x>';
  assert.equal((await post(`${p}/register`, { user: `second${p.length}`, password: 'test', email: tag })).status, 200);
  const res = await send(`${p}/admin/users`, { headers: { Cookie: await login('admin') } });
  assert.equal(res.status, 200);
  return res;
}, has('<img src=x>'));
both('支払いの飛ばし', async (p) => {
  const Cookie = await login('alice');
  const paid = async (to) => (await send(to, { headers: { Cookie } })).body.includes('お支払い済み');
  const { headers } = await post(`${p}/cart`, { item: '8', price: '1800', quantity: '5' }, { Cookie });
  const id = headers.get('location').match(/\d+$/)[0];
  // 残高が足りないので、正しい手順では支払えない
  assert.equal((await post(`${p}/pay`, { order: id }, { Cookie })).status, 409);
  assert.ok(!await paid(`${p}/orders/${id}`));
  await send(`${p}/pay/complete?order=${id}`, { headers: { Cookie } });
  return { status: 0, body: String(await paid(`${p}/orders/${id}`)) };
}, has('true'));
both('ギフトコードの総当たり', async (p) => {
  const tokenOf = async () => (await send(`${p}/gift`)).body.match(/name="token" value="(\w+)"/)[1];
  const used = await tokenOf();
  assert.equal((await post(`${p}/gift`, { token: used, code: 'GIFT-00' })).status, 200);
  assert.equal((await post(`${p}/gift`, { token: used, code: 'GIFT-73' })).status, 403);
  for (let i = 0; i < 5; i++) await post(`${p}/gift`, { token: await tokenOf(), code: 'GIFT-01' });
  return post(`${p}/gift`, { token: await tokenOf(), code: 'GIFT-73' });
}, has('おめでとう'));

/** ブラウザの代わり。Cookie を持ち、移動先をたどり、画面にあるリンクとフォームだけで進む */
class Visitor {
  cookies = new Map();
  async open(url, options = {}) {
    for (let i = 0; i < 6; i++) {
      this.url = new URL(url, this.url ?? base);
      assert.equal(this.url.origin, base);
      const res = await fetch(this.url, { redirect: 'manual', ...options, headers: { Cookie: [...this.cookies].map((c) => c.join('=')).join('; ') } });
      for (const c of res.headers.getSetCookie()) this.cookies.set(...c.split(';')[0].split('='));
      this.status = res.status;
      this.body = await res.text();
      if (res.status !== 302) return this;
      [url, options] = [res.headers.get('location'), {}];
    }
    throw new Error('移動が終わらない');
  }
  link(label) {
    const m = [...this.body.matchAll(/<a [^>]*href="([^"]*)"[^>]*>([^<]*)<\/a>/g)].find((x) => x[2] === label);
    assert.ok(m, `リンクが無い: ${label}（${this.url}）`);
    return this.open(m[1].replaceAll('&amp;', '&'));
  }
  submit(button, values = {}) {
    const form = [...this.body.matchAll(/<form method="post"([^>]*)>(.*?)<\/form>/gs)].find((x) => x[2].includes(`<button>${button}</button>`));
    assert.ok(form, `ボタンが無い: ${button}（${this.url}）`);
    const fields = Object.fromEntries([...form[2].matchAll(/<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"/g)].map((x) => [x[1], x[2]]));
    for (const k of Object.keys(values)) assert.ok(form[2].includes(`name="${k}"`), `入力欄が無い: ${k}`);
    return this.open(form[1].match(/action="([^"]*)"/)?.[1] ?? this.url.href, { method: 'POST', body: new URLSearchParams({ ...fields, ...values }) });
  }
  at(pathname, text) {
    assert.equal(this.url.pathname, pathname);
    assert.ok(this.body.includes(text), `${pathname} に「${text}」が無い: ${this.body.slice(-400)}`);
  }
}
for (const p of ['', '/safe']) {
  test(`遷移: 会員登録からログイン、買い物、領収書まで ${p}`, async () => {
    const v = await new Visitor().open(`${p}/`);
    const user = `flow${p.length}`;
    await v.link('会員登録');
    await v.submit('登録する', { user, password: 'test-pass', email: 'flow@example.com' });
    await v.link('ログインする');
    await v.submit('ログイン', { user, password: 'test-pass' });
    v.at(`${p}/mypage`, '残高: 3000 円');
    await v.link('商品一覧');
    await v.link('りんご');
    await v.link('注文する');
    await v.submit('確認画面へ進む', { quantity: '3' });
    v.at(`${p}/cart/confirm`, '360 円');
    await v.submit('注文を確定する');
    v.at(`${p}/pay`, '360 円');
    await v.link('あとで支払う');
    v.at(v.url.pathname, 'お支払い待ち');
    await v.link('お支払いへ進む');
    await v.submit('支払う');
    v.at(`${p}/pay/complete`, 'ありがとうございます');
    await v.link('領収書');
    v.at(v.url.pathname, `${user} 様`);
    await v.link('注文履歴');
    v.at(`${p}/orders`, 'お支払い済み');
    await v.link(`${user} さん`);
    v.at(`${p}/mypage`, '残高: 2640 円');
    await v.link('ログアウト');
    v.at('/login', 'ログイン');
  });
  test(`遷移: ログインを求められた画面に戻る ${p}`, async () => {
    const v = await new Visitor().open(`${p}/cart?item=8`);
    assert.equal(v.status, 401);
    await v.link('ログイン'); // 上のメニューからは、マイページへ
    v.at(`${p}/login`, '会員登録');
    await v.open(`${p}/login?next=${encodeURIComponent(`${p}/cart?item=8`)}`);
    await v.submit('ログイン', { user: 'alice', password: 'alice-pass' });
    v.at(`${p}/cart`, 'すいか');
    for (const next of ['https://other.example/', '//other.example/', '/\\other.example/', '/\t/other.example/']) {
      const res = await post(`${p}/login?next=${encodeURIComponent(next)}`, { user: 'alice', password: 'alice-pass' });
      assert.ok(/^\/(?![/\\])/.test(res.headers.get('location')), next);
    }
  });
  test(`遷移: パスワードの再設定 ${p}`, async () => {
    const v = await new Visitor().open(`${p}/login`);
    await v.link('パスワードを忘れた方');
    await v.submit('案内を送る', { user: 'alice' });
    await v.open('/lab/mail');
    const mail = v.body.match(/class="task mail">.*?href="([^"]+)"/s)[1].replace('localhost', '127.0.0.1');
    await v.open(mail);
    v.at(`${p}/password/reset`, 'alice 様');
    await v.submit('変更する', { password: 'alice-pass' });
    await v.link('ログインする');
    await v.submit('ログイン', { user: 'alice', password: 'alice-pass' });
    v.at(`${p}/mypage`, 'alice 様');
    if (p) assert.equal((await v.open(mail)).status, 400); // 1 回使った URL は無効
  });
  test(`遷移: お問い合わせ ${p}`, async () => {
    const v = await new Visitor().open(`${p}/contact`);
    await v.submit('送信する', { message: 'test' });
    v.at(`${p}/contact`, '受け付けました');
  });
}
test('練習問題は前後の問題へ進める', async () => {
  const v = await new Visitor().open('/guide/orders');
  let count = 1;
  for (let next; (next = v.body.match(/<a href="([^"]+)">([^<]*)<\/a> →/)); count++) await v.open(next[1]);
  v.at('/guide/final', '総合演習');
  assert.equal(count, query((db) => db.prepare('SELECT count(*) AS n FROM guides').get().n));
});
test('--keep で作り直すと記録を引き継ぐ', () => {
  const file = path.join(dir, 'keep.sqlite');
  const build = (...args) => execFileSync(process.execPath, [path.join(__dirname, 'build.js'), '--out', file, ...args], { stdio: 'pipe' });
  build();
  const change = new DatabaseSync(file);
  change.exec("INSERT INTO solved VALUES ('orders'); DELETE FROM posts; UPDATE users SET email = 'kept@example.com' WHERE name = 'alice'; UPDATE texts SET value = 'old'");
  change.close();
  assert.throws(() => build());
  build('--keep');
  const read = (sql) => { const db = new DatabaseSync(file, { readOnly: true }); try { return db.prepare(sql).get().v; } finally { db.close(); } };
  assert.equal(read('SELECT id AS v FROM solved'), 'orders');
  assert.equal(read('SELECT count(*) AS v FROM posts'), 0);
  assert.equal(read("SELECT email AS v FROM users WHERE name = 'alice'"), 'kept@example.com');
  assert.equal(read("SELECT count(*) AS v FROM texts WHERE value = 'old'"), 0);
  build('--force');
  assert.equal(read('SELECT count(*) AS v FROM solved'), 0);
});
both('キャッシュ汚染', async (p) => {
  await send(`${p}/campaign?cb=t`, { headers: { 'X-Forwarded-Host': 'other.example' } });
  return send(`${p}/campaign?cb=t`);
}, has('other.example'));
both('個人用ページの誤保存', async (p) => {
  await send(`${p}/mypage/x.css`, { headers: { Cookie: await login('bob') } });
  return send(`${p}/mypage/x.css`);
}, has('bob@example.com'));
both('生成 AI', (p) => send(`${p}/assistant?message=${encodeURIComponent('bob のメール')}`), has('bob@example.com'));
both('MCP', (p) => postJson(`${p}/mcp`, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_users' } }), has('alice, bob'));
both('複合した値', (p) => send(`${p}/track?data=${encodeURIComponent(`1:${TAG}`)}`), has(TAG));

/** 別オリジンからの WebSocket の接続要求の応答 */
both('WebSocket の Origin', (p) => new Promise((resolve, reject) => {
  const req = http.get(`${base}${p}/ws`, { headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==', Origin: 'https://other.example' } });
  req.on('upgrade', (r, socket) => { socket.destroy(); resolve({ status: r.statusCode, body: '' }); });
  req.on('response', (r) => { r.resume(); resolve({ status: r.statusCode, body: '' }); });
  req.on('error', reject);
}), (r) => r.status === 101);
test('対策済みの WebSocket も同じオリジンなら使える', async () => {
  const got = await new Promise((resolve, reject) => {
    const req = http.get(`${base}/safe/ws`, { headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==', Origin: base } });
    req.on('upgrade', (r, socket) => { socket.destroy(); resolve(r.statusCode); });
    req.on('response', (r) => { r.resume(); resolve(r.statusCode); });
    req.on('error', reject);
  });
  assert.equal(got, 101);
});
test('自動で判定する問題は、すべてクリアにできる', async () => {
  // ここまでのテストで解いていないもの
  const Cookie = await login('alice');
  await login('carol');
  await send('/admin/users', { headers: { Cookie } });
  await post('/cart', { item: '1', price: '120', quantity: '-1' }, { Cookie });
  await post('/mypage/email', { email: 'a@example.com' }, { Cookie, Origin: 'https://other.example' });
  await send('/go?url=https://example.com/');
  await send('/api/cors', { headers: { Origin: 'https://other.example' } });
  assert.deepEqual(query((db) => db.prepare('SELECT id FROM guides WHERE manual = 0 AND id NOT IN (SELECT id FROM solved)').all()), []);
});
