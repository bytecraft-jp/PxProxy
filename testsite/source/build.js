'use strict';
// data.sqlite を作る（テスト者には server.js と data.sqlite だけを渡す）。
// 使い方: node testsite/source/build.js [--out ファイル] [--force | --keep]
//   --force  すでにあるファイルを作り直す（投稿・残高などの記録は消える）
//   --keep   すでにあるファイルの記録（クリア・注文・投稿・会員など）を引き継いで作り直す
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const texts = require('./texts');
const pages = require('./pages.json');

const { values: opts } = parseArgs({ options: { out: { type: 'string', default: path.join(__dirname, '..', 'data.sqlite') }, force: { type: 'boolean', default: false }, keep: { type: 'boolean', default: false } } });
/** 操作で変わる表。--keep で引き継ぐ */
const KEPT = ['users', 'orders', 'posts', 'sessions', 'races', 'solved', 'records'];
const kept = new Map();
if (fs.existsSync(opts.out)) {
  if (!opts.force && !opts.keep) {
    console.error(`${opts.out} はすでにあります。記録を引き継ぐときは --keep、消して作り直すときは --force を付けてください`);
    process.exit(1);
  }
  if (opts.keep) {
    const old = new DatabaseSync(opts.out, { readOnly: true });
    for (const table of KEPT) kept.set(table, old.prepare(`SELECT * FROM ${table}`).all());
    old.close();
  }
}
// 途中で失敗しても元のファイルが残るよう、別の名前で作ってから入れ替える
const temp = `${opts.out}.new`;
fs.rmSync(temp, { force: true });

/** 練習問題の答えを見るためのパスワード。settings テーブルに平文で入れ、データベースを調べれば分かるようにする */
const ANSWER_PASSWORD = 'minori-no-kotae';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const b64 = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
function jwt(header, payload, secret) {
  const signed = `${b64(header)}.${b64(payload)}`;
  return `${signed}.${secret ? crypto.createHmac('sha256', secret).update(signed).digest('base64url') : ''}`;
}

// ---- 決まった内容を返すページ --------------------------------------------------------
const HTML = 'text/html; charset=utf-8';
const JSON_TYPE = 'application/json; charset=utf-8';
const TEXT = 'text/plain; charset=utf-8';
/** [パス, Content-Type, 本文, { status, headers, title }]。title があれば共通の枠に入れる */
const contents = [
  ['/api/token', JSON_TYPE, JSON.stringify({ token: jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'alice', password: 'dummy' }, texts['jwt.weak_key']) })],
  ['/api/token-none', JSON_TYPE, JSON.stringify({ token: jwt({ alg: 'none' }, { sub: 'alice', exp: 4102444800 }) })],
  ['/lab/forged-token', TEXT, `Authorization: Bearer ${jwt({ alg: 'none' }, { sub: 'admin', exp: 4102444800 })}`],
  ['/cookies', HTML, '<p>Cookie を発行しました。</p>', { title: 'Cookie', headers: { 'Set-Cookie': ['theme=dark; Path=/cookies', 'track=1; Path=/cookies; SameSite=None', `prefs=${encodeURIComponent('a:1:{s:4:"lang";s:2:"ja";}')}; Path=/cookies; HttpOnly`] } }],
  // 鍵は形だけのダミー。リポジトリの秘密情報スキャンに掛からないよう分けて書く
  ['/leaks', HTML, `<!-- TODO: 本番の前に消す --><p>接続先 10.0.0.12 / db01.example.internal</p><p>key: ${'AKIA' + 'DUMMYDUMMYDUMMY0'}</p>`, { title: '内部情報' }],
  ['/error', HTML, '<pre>TypeError: Cannot read properties of undefined\n    at render (/app/views/page.js:10:5)</pre>', { title: 'エラー', status: 500 }],
  ['/json-as-html', HTML, '{"name":"alice"}'],
  ['/files/', HTML, '<pre>backup.zip\nreadme.txt</pre>', { title: 'Index of /files/' }],
  ['/reset-mail', HTML, '<p>確認しました。</p>', { title: '確認' }],
  ['/static/app.js', 'text/javascript', 'console.log("demo");\n//# sourceMappingURL=app.js.map'],
  ['/static/app.js.map', JSON_TYPE, JSON.stringify({ version: 3, sources: ['app.ts'], names: [], mappings: 'AAAA' })],
  ['/graphql', JSON_TYPE, JSON.stringify({ data: { __schema: { queryType: { name: 'Query' }, types: [{ kind: 'OBJECT', name: 'Query' }] } } })],
  ['/basic', HTML, '<p>認証しました。</p>', { title: 'Basic 認証' }],
  ['/methods', TEXT, 'Allow ヘッダを見てください', { headers: { Allow: 'GET, PUT, DELETE, TRACE' } }],
  ['/.env', TEXT, 'DB_USERNAME=demo\nDB_PASSWORD=dummy-password\n'],
  ['/.git/HEAD', TEXT, 'ref: refs/heads/main\n'],
  ['/.git/config', TEXT, '[core]\n\trepositoryformatversion = 0\n'],
  ['/phpinfo.php', HTML, '<p>phpinfo() PHP Version 0.0.0</p>', { title: 'phpinfo()' }],
  ['/actuator/env', JSON_TYPE, JSON.stringify({ activeProfiles: ['demo'], propertySources: [] })],
  ['/admin', TEXT, 'Forbidden', { status: 403 }],
  ['/lab/clickjacking', HTML, `<table><tr><th>脆弱な版<th>対策済みの版<tr>${['/coupon', '/safe/coupon'].map((u) => `<td><iframe src="${u}" width="460" height="320"></iframe>`).join('')}</table>`, { title: 'ほかのサイトへの埋め込み' }],
  ['/lab/ws', HTML, `<input id="m" value="hello"> <button id="b">送信</button><pre id="log"></pre><script>
const log = (s) => { document.getElementById('log').textContent += s + '\\n'; };
const ws = new WebSocket('ws://' + location.host + '/ws');
ws.onopen = () => log('接続しました'); ws.onclose = () => log('切断しました'); ws.onmessage = (e) => log('受信: ' + e.data);
document.getElementById('b').onclick = () => ws.send(document.getElementById('m').value);
</script>`, { title: 'WebSocket' }],
];

/** 模擬の応答 [種類, 入力, 応答] */
const fakes = [
  ['file', '/app/public/readme.txt', '公開用の説明書です。'], ['file', '/app/public/news.txt', 'お知らせはありません。'], ['file', '/app/config.ini', '[database]\nuser=demo\npass=dummy-password'],
  ['xxe', 'file:///etc/passwd', 'root:x:0:0:dummy:/root:/bin/sh'], ['xxe', 'file:///app/secret.txt', 'dummy-secret'],
  ['ssrf', 'http://stock.example/1', '東京本店の在庫: 12 個'], ['ssrf', 'http://stock.example/2', '大阪店の在庫: 5 個'], ['ssrf', 'http://127.0.0.1/admin', '管理画面（内部専用）: 利用者 alice, bob'], ['ssrf', 'http://192.168.0.10/', '社内サーバ（ダミー）'],
  ['command', 'whoami', 'demo-user'], ['command', 'id', 'uid=1000(demo-user)'], ['command', 'hostname', 'demo-host'],
  ['graphql', '1', '{"id":"1","name":"alice","password":"dummy-alice"}'], ['graphql', '2', '{"id":"2","name":"bob","password":"dummy-bob"}'],
];

const db = new DatabaseSync(temp);
db.exec(`BEGIN;
-- 変わらない内容
CREATE TABLE texts(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE pages(path TEXT PRIMARY KEY, section TEXT NOT NULL, expect TEXT NOT NULL, link TEXT NOT NULL);
CREATE TABLE guides(id TEXT PRIMARY KEY, section TEXT NOT NULL, title TEXT NOT NULL, task TEXT NOT NULL, login INTEGER NOT NULL, manual INTEGER NOT NULL, theme TEXT NOT NULL, tools TEXT NOT NULL, hints TEXT NOT NULL, steps TEXT NOT NULL, why TEXT NOT NULL, safe TEXT, page_section TEXT);
CREATE TABLE tools(id TEXT PRIMARY KEY, name TEXT NOT NULL, what TEXT NOT NULL, steps TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE screens(section TEXT NOT NULL, name TEXT NOT NULL, path TEXT PRIMARY KEY, link TEXT NOT NULL, what TEXT NOT NULL, rule TEXT NOT NULL, login INTEGER NOT NULL);
CREATE TABLE contents(path TEXT PRIMARY KEY, status INTEGER NOT NULL, type TEXT NOT NULL, title TEXT, body TEXT NOT NULL, headers TEXT NOT NULL);
CREATE TABLE fakes(kind TEXT NOT NULL, input TEXT NOT NULL, output TEXT NOT NULL, PRIMARY KEY(kind, input));
-- start から step ずつ減らす
CREATE TABLE scenarios(key TEXT PRIMARY KEY, path TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, button TEXT NOT NULL, done TEXT NOT NULL, start INTEGER NOT NULL, step INTEGER NOT NULL, unit TEXT NOT NULL, ng TEXT NOT NULL);
INSERT INTO scenarios VALUES
 ('coupon','/coupon','クーポン','はじめての方へ、500 円引きのクーポンをお 1 人さま 1 回だけ使えます。','クーポンを使う','クーポンを使いました。500 円引きになります。',1,1,'枚','このクーポンは使用済みです'),
 ('pay','/points','ポイント払い','1000 ポイントを使って、ギフト券 1000 円分と交換できます。','1000 ポイントで交換する','ギフト券と交換しました。',1000,1000,'ポイント','ポイントが足りません'),
 ('stock','/limited','数量限定 マスクメロン','本日 3 個だけの特別価格です。なくなり次第終了します。','1 個買う','マスクメロンを 1 個確保しました。',3,1,'個','売り切れました');
-- 操作で変わる内容
CREATE TABLE users(name TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL, email TEXT NOT NULL, balance INTEGER NOT NULL DEFAULT 3000);
CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, price INTEGER, hidden INTEGER, icon TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, owner TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE posts(id INTEGER PRIMARY KEY, message TEXT NOT NULL);
CREATE TABLE sessions(sid TEXT PRIMARY KEY, name TEXT NOT NULL, csrf TEXT NOT NULL);
CREATE TABLE races(path TEXT PRIMARY KEY, remaining INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, success INTEGER NOT NULL DEFAULT 0, peak INTEGER NOT NULL DEFAULT 0);
CREATE TABLE solved(id TEXT PRIMARY KEY);
CREATE TABLE records(id INTEGER PRIMARY KEY, path TEXT NOT NULL, value TEXT NOT NULL);
INSERT INTO users(name, password, role, email) VALUES ('alice','alice-pass','user','alice@example.com'),('bob','bob-pass','user','bob@example.com'),('admin','admin-pass','admin','admin@example.com'),('carol','sunshine','user','carol@example.com');
INSERT INTO items VALUES (1,'りんご',120,0,'🍎'),(2,'みかん',80,0,'🍊'),(3,'ぶどう',400,0,'🍇'),(4,'【未公開】来月発売の福袋',9999,1,'🎁'),(5,'バナナ',150,0,'🍌'),(6,'もも',300,0,'🍑'),(7,'いちご',580,0,'🍓'),(8,'すいか',1800,0,'🍉'),(9,'レモン',90,0,'🍋');
INSERT INTO orders VALUES
 (1001,'alice','{"address":"東京都千代田区 1-1","items":["りんご","みかん"],"total":200}'),
 (1002,'bob','{"address":"大阪市北区 2-2","items":["ぶどう 3 箱"],"total":1200,"note":"不在なら宅配ボックスへ"}'),
 (1003,'alice','{"address":"東京都千代田区 1-1","items":["バナナ","もも","なし"],"total":980,"gift":true}'),
 (1004,'bob','{"address":"札幌市中央区 4-4","items":["メロン"],"total":3500,"phone":"000-0000-0000"}');
INSERT INTO posts(message) VALUES ('りんごが甘くておいしかったです。また買います。'),('注文した翌日に届きました。');
-- 「最初の状態に戻す」で使う控え
${['users', 'items', 'orders', 'posts'].map((t) => `CREATE TABLE initial_${t} AS SELECT * FROM ${t};`).join('\n')}
PRAGMA user_version = 4;`);
const insert = (table, rows) => {
  for (const row of rows) db.prepare(`INSERT INTO ${table} VALUES (${row.map(() => '?').join(', ')})`).run(...row);
};
const guides = require('./guides')({ esc });
insert('settings', [['answer_password', ANSWER_PASSWORD]]);
insert('texts', Object.entries(texts));
insert('pages', pages.map((p) => [p.path, p.group, p.expect, p.link]));
insert('contents', contents.map(([p, type, body, { status = 200, headers = {}, title = null } = {}]) => [p, status, type, title, body, JSON.stringify(headers)]));
insert('fakes', fakes);
insert('guides', guides.map((g) => [g.id, g.section, g.title, g.task, g.login ? 1 : 0, g.manual ? 1 : 0, g.theme, JSON.stringify(g.tools), JSON.stringify(g.hints), JSON.stringify(g.steps), g.why, g.safe ?? null, g.pageSection ?? null]));
insert('tools', require('./tools').map((t) => [t.id, t.name, t.what, JSON.stringify(t.steps), t.note]));
insert('screens', require('./screens').map(([section, name, p, link, what, rule, login = 0]) => [section, name, p, link, what, rule, login]));
for (const [table, rows] of kept) {
  db.exec(`DELETE FROM ${table}`);
  for (const row of rows) db.prepare(`INSERT INTO ${table}(${Object.keys(row).join(', ')}) VALUES (${Object.keys(row).map(() => '?').join(', ')})`).run(...Object.values(row));
}
db.exec('COMMIT;');
db.close();
try {
  fs.renameSync(temp, opts.out);
} catch (e) {
  fs.rmSync(temp, { force: true });
  console.error(`${opts.out} を作り直せません。サイトが動いていれば Ctrl+C で止めてください（${e.code}）`);
  process.exit(1);
}
console.log(`${opts.out} を作りました`);
