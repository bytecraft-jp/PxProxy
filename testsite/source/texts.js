'use strict';
// 画面と応答の文言。[[名前]] は server.js が値に置き換える。
const form = (fields, button, more = '') => `<form method="post"${more}>${fields}<p><button>${button}</button></p></form>`;
const field = (label, name, value = '', more = '') => `<p><label>${label}<br><input name="${name}" value="${value}"${more}></label></p>`;
const search = (name, button, label) => `<form class="search"><input name="${name}" placeholder="${label}"> <button>${button}</button></form>`;
/** 画面のスクリプトから JSON を送るフォーム。data-body があればそれを送る */
const api = (fields, button, body) => `<form id="api"${body ? ` data-body='${body}'` : ''}>${fields}<p><button>${button}</button></p></form><div id="out"></div>`;
const chat = (target, property) => `<input id="m" placeholder="ご質問をどうぞ"> <button id="b">送信</button><div id="log" class="box"></div><script>
const ws = new WebSocket('ws://' + location.host + '${target}');
ws.onmessage = (e) => { const p = document.createElement('p'); p.${property} = e.data; document.getElementById('log').append(p); };
document.getElementById('b').onclick = () => ws.send(document.getElementById('m').value);
</script>`;
const hash = (property) => `<p>カテゴリ: <b id="out"></b></p><div class="box">毎週金曜日は特売日です。</div><script>document.getElementById('out').${property} = decodeURIComponent(location.hash.slice(1));</script>`;

module.exports = {
  layout: `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>[[title]] | くだもの屋 みのり</title><style>body{font:16px/1.7 system-ui,'Yu Gothic UI',sans-serif;margin:0;color:#2b2b2b;background:#faf8f4}a{color:#a33b12}header{background:#fff;border-bottom:3px solid #e2673a}header>div,main,footer>div{max-width:1040px;margin:auto;padding:14px 20px}header .top{display:flex;gap:18px;align-items:center;flex-wrap:wrap}.logo{font-size:24px;font-weight:700;color:#d4521f;text-decoration:none;margin-right:auto}nav{display:flex;gap:18px;flex-wrap:wrap;padding-top:8px}nav a{color:#444;text-decoration:none}main{min-height:55vh}h1{font-size:26px}input,select,textarea{font:inherit;padding:7px 10px;border:1px solid #c9c2b6;border-radius:6px;max-width:100%}button,.btn{font:inherit;background:#d4521f;color:#fff;border:0;border-radius:6px;padding:8px 18px;cursor:pointer;text-decoration:none;display:inline-block}.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:16px}.card,.box{background:#fff;border:1px solid #e7e0d4;border-radius:10px;padding:16px}.card{text-align:center}.icon{font-size:54px;line-height:1.3}.price{font-weight:700;color:#c0390b}.hero{background:#ffe9d6;border-radius:12px;padding:22px 26px;margin-bottom:22px}.notice{background:#fff4d6;border-left:5px solid #e0a020;padding:10px 14px;white-space:pre-wrap;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;background:#fff}td,th{border-bottom:1px solid #e7e0d4;padding:9px 12px;text-align:left}footer{background:#4a4038;margin-top:40px}footer,footer a{color:#eee}footer a{margin-right:18px}</style>
<header><div><div class="top"><a class="logo" href="[[p]]/">🍎 くだもの屋 みのり</a><form action="[[p]]/search"><input name="q" placeholder="商品を検索"> <button>検索</button></form>[[member]]</div>
<nav><a href="[[p]]/products">商品一覧</a><a href="[[p]]/coupon">クーポン</a><a href="[[p]]/limited">数量限定</a><a href="[[p]]/sale">会員限定セール</a><a href="[[p]]/reviews">レビュー</a><a href="[[p]]/news#新着">お知らせ</a><a href="[[p]]/orders">注文履歴</a><a href="[[p]]/support">チャットサポート</a></nav></div></header>
<main><h1>[[title]]</h1>[[body]]</main>
<footer><div><p><a href="[[p]]/download?name=readme.txt">ご利用ガイド</a><a href="[[p]]/help">ヘルプ</a><a href="[[p]]/contact">お問い合わせ</a><a href="[[p]]/go?url=/track?data=100:alice">配送業者のサイト</a><a href="[[p]]/stock/import">仕入れ先の方へ</a><a href="[[p]]/shipping/ping">店員用</a></p><p>練習用の架空の店です。<a href="/guide">練習問題へ</a></p></div></footer></html>`,
  'layout.member': '<span><a href="[[p]]/mypage">[[name]] さん</a>　<a href="/logout">ログアウト</a></span>',
  'layout.guest': '<span><a href="[[p]]/login">ログイン</a>　<a href="[[p]]/register">会員登録</a></span>',
  'lab.layout': `<!doctype html><html lang="ja"><meta charset="utf-8"><title>[[title]] | 練習問題</title><style>body{font:16px/1.8 system-ui,'Yu Gothic UI',sans-serif;max-width:960px;margin:24px auto;padding:0 18px;color:#1d2b3a}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd6e0;padding:7px 11px;text-align:left}code{background:#eaf0f6;padding:1px 6px;border-radius:4px;overflow-wrap:anywhere}li{margin:7px 0}button{font:inherit;padding:6px 16px}.task{background:#eaf3ff;border-left:5px solid #2d6fb7;padding:12px 16px}details{border:1px solid #ccd6e0;border-radius:8px;padding:9px 14px;margin:10px 0}summary{cursor:pointer;font-weight:600}.wrong{background:#fdeaea;border-left:5px solid #c0392b;padding:10px 14px}.done{background:#e4f6ec;border-left:5px solid #2b9a5f;padding:10px 14px}.flow{background:#f4f7fa;border-radius:8px;padding:10px 14px;margin:10px 0}.near{display:flex;justify-content:space-between;gap:20px;border-top:1px solid #ccd6e0;padding-top:12px;margin-top:26px}textarea{font:14px/1.6 monospace;width:100%;box-sizing:border-box}</style><p><a href="/guide">問題の一覧</a> / <a href="/guide/screens">店の画面と決まり</a> / <a href="/guide/tools">pxproxy の機能</a> / <a href="/">店を開く</a></p><h1>[[title]]</h1>[[body]]</html>`,

  // 練習問題
  'index.title': 'Web 診断の練習問題',
  index: `<p>架空の通販サイト「くだもの屋 みのり」を診断する練習です。店には、わざと弱点を残してあります。この PC の中だけで使ってください。</p>
<ol><li>pxproxy の「ブラウザ起動」で開いたブラウザで、<a href="/">店</a>を一通り操作します。画面のつながりと本来の決まりは「<a href="/guide/screens">店の画面と決まり</a>」にあります。</li><li>問題を選び、課題を読んで<b>まず自分で試します</b>。</li><li>使い方が分からない機能は「<a href="/guide/tools">pxproxy の機能</a>」で確かめます。</li><li>行き詰まったら、ヒントを上から 1 つずつ開きます。</li><li>最後に答えを見て、原因と直し方を自分の言葉で説明できるか確かめます。答えを見るにはパスワードが必要です。</li></ol>
<p>店のログインには、練習用の会員 <b>alice / alice-pass</b> を使ってください。</p>
<p>ほかの会員として試したいときは、店の<a href="/register">会員登録</a>で自分の会員を増やせます。</p>
<p class="done">クリア: [[done]] / [[total]] 問　[[next]]</p>[[tables]]
<h2>やり直す</h2><p>注文・投稿・クリアの記録は保存され、サイトを止めても残ります。</p><form method="post" action="/lab/restore"><button>すべて最初の状態に戻す</button></form>`,
  'index.table': '<h2>[[section]]（[[done]] / [[total]]）</h2><table><tr><th width="60">状態<th>問題<th width="260">主に使う機能[[rows]]</table>',
  'index.row': '<tr><td>[[mark]]<td>[[link]]<td>[[tools]]',
  'index.next': '次の問題: [[link]]', 'index.all_done': 'すべてクリアしました。',
  'guide.link': '<a href="/guide/[[id]]">問 [[n]]　[[title]]</a>', 'guide.title': '問 [[n]]　[[title]]',
  'guide.prev': '← [[link]]', 'guide.next': '[[link]] →',
  'tool.link': '<a href="/guide/tools#[[id]]">[[name]]</a>', 'tool.separator': '、',
  'screens.title': '店の画面と決まり',
  screens: `<p>診断では「本来どう動くべきか」を先に知っておくと、おかしな動きに気付けます。ここに書いた決まりと違う動きを見つけたら、それが問題の候補です。</p>
<h2>主な画面の流れ</h2>
<div class="flow"><b>買い物</b>（ログインが必要）<br>商品一覧 → 商品の説明 → ご注文（数量） → ご注文の確認 → お支払い → ご注文の完了 → 注文の詳細 → 領収書</div>
<div class="flow"><b>会員登録</b><br>会員登録 → 登録の完了 → ログイン → マイページ</div>
<div class="flow"><b>パスワードの再設定</b><br>ログイン → パスワードの再設定 → 案内メール（<a href="/lab/mail">練習用の受信箱</a>） → 新しいパスワード → ログイン</div>
<div class="flow"><b>外部サービスとの連携</b><br>マイページ → 連携の許可 → 連携アプリの画面（コードを渡す）</div>
<p>ログインが必要な画面を先に開いたときは、ログインの後にその画面へ戻ります。</p>[[tables]]`,
  'screens.table': '<h2>[[section]]</h2><table><tr><th width="200">画面<th>できること<th>本来の決まり[[rows]]</table>',
  'screens.row': '<tr><td><a href="[[link]]">[[name]]</a><br><code>[[path]]</code>[[login]]<td>[[what]]<td>[[rule]]', 'screens.login': '<br><small>ログインが必要</small>',
  'tools.title': 'pxproxy の機能',
  tools: `<h2>最初の準備</h2><ol><li>pxproxy で「新規案件を作成」し、「▶ プロキシ開始」を押します。</li><li>「ブラウザ起動」で開いたブラウザで、この店を開きます。「ログ」に通信が並べば準備完了です。</li><li>「ログ」で店の通信を右クリックし、「このホストを診断対象に追加」を選びます。インターセプト、権限チェック、能動チェックで必要です。</li></ol><p>画面から変えられない値は、「ログ」で通信を見つけ、「再送信」で 1 か所ずつ変えて試すのが基本です。</p>[[rows]]`,
  'tools.row': '<h2 id="[[id]]">[[name]]</h2><p>[[what]]</p><ol>[[steps]]</ol><p><b>気を付けること:</b> [[note]]</p><details><summary>この機能を使う問題</summary><ul>[[guides]]</ul></details>',
  'tools.none': '<li>専用の問題はありません。店を操作した通信で試してください。',
  'mail.title': 'alice の受信箱（練習用）', mail: '<p>店から alice あてに送られたメールです。新しい順に並びます。実際にはメールを送っていません。</p>[[rows]]<p><a href="/password/forgot">パスワードの再設定に戻る</a></p>',
  'mail.row': '<div class="task mail">くだもの屋 みのりです。次の URL から、新しいパスワードを設定してください。<br><a href="[[url]]">[[url]]</a></div><br>', 'mail.none': '<p>まだ届いていません。</p>',
  'mark.done': '✅ 済', 'mark.none': '未',
  guide: `<p>[[section]]<br>主に使う機能: [[tools]]</p><h2>課題</h2><div class="task">[[task]]</div>[[login]][[status]]
<h2>ヒント</h2>[[hints]]
<h2>答え合わせ</h2>[[answer]]<div class="near"><span>[[prev]]</span><span>[[next]]</span></div>`,
  'guide.locked': `[[error]]<p>まず自分で試してください。答えを見るにはパスワードが必要です。パスワードは、サイトのデータベース（data.sqlite）の中にあります。</p><form method="post"><label>答えのパスワード <input name="key" autocomplete="off"></label> <button>答えを見る</button></form>`,
  'guide.wrong': '<p class="wrong">パスワードが違います。</p>',
  'guide.answer': '<p>弱点の名前: <b>[[theme]]</b></p><h3>手順</h3><ol>[[steps]]</ol><h3>原因と直し方</h3><p>[[why]]</p>[[safe]][[pages]]',
  'guide.hint': '<details><summary>ヒント [[n]]</summary><p>[[hint]]</p></details>',
  'guide.login': '<p>この問題は<a href="/login">ログイン</a>が必要です。練習用の会員は alice / alice-pass です。</p>',
  'guide.done': '<p class="done">✅ クリアしました。答え合わせで、原因と直し方も確かめてください。</p>',
  'guide.auto': '<p>成功すると、サイトが見つけてこのページに「クリア」と出します（ページを開き直してください）。</p>',
  'guide.manual': '<form method="post" action="/lab/solved"><input type="hidden" name="id" value="[[id]]"><p>この問題は、成功したかを自分で判断します。 <button>できた</button></p></form>',
  'guide.safe': '<h3>対策済みの店で確かめる</h3><p>[[safe]]</p>',
  'guide.pages': '<h3>見つかるもの</h3><table><tr><th>ページ<th>問題[[rows]]</table>',
  'guide.page': '<tr><td><a href="[[link]]">[[link]]</a><td>[[expect]]',
  'passive.title': '調査用のページ',
  passive: '<p>1 つずつ開き、応答のヘッダと中身を見て、何が問題か考えてください。</p><ol>[[rows]]</ol>',

  // 共通の応答
  'error.not_found': 'Not Found',
  'error.host': 'localhost か 127.0.0.1 で開いてください',
  'error.too_large': 'Body が大きすぎます',
  'error.login': 'ログインしてください',
  'error.forbidden': 'この内容を見る権限がありません',
  'error.json': 'JSON のオブジェクトを送ってください',
  'need_login.title': 'ログインが必要です',
  need_login: '<p>ご利用には<a href="[[p]]/login?next=[[next]]">ログイン</a>が必要です。</p>',
  notice: '<p class="notice">[[message]]</p>',
  result: '<p class="notice">[[message]]</p><p><a href="">前の画面に戻る</a></p>',
  saved: '<h2>[[label]]</h2><ul>[[rows]]</ul>',
  'saved.none': '<li>まだありません',
  api: `<script>
const form = document.getElementById('api');
form.onsubmit = async (e) => {
  e.preventDefault();
  const body = form.dataset.body || JSON.stringify(Object.fromEntries(new FormData(form)));
  const res = await fetch('[[path]]', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
  const table = document.createElement('table');
  const add = (value, name) => {
    if (value && typeof value === 'object') return Object.entries(value).forEach(([k, v]) => add(v, name ? name + '.' + k : k));
    const row = table.insertRow();
    row.insertCell().textContent = name;
    row.insertCell().textContent = value;
  };
  add(await res.json(), '');
  document.getElementById('out').replaceChildren(table);
};
</script>`,

  // 商品と注文
  'home.title': 'ようこそ、くだもの屋 みのりへ',
  home: '<div class="hero"><b>はじめての方へ</b><br>500 円引きのクーポンを配布中です。 <a class="btn" href="[[p]]/coupon">クーポンを使う</a></div><h2>おすすめの商品</h2><div class="cards">[[cards]]</div><h2>サービス</h2><p><a href="[[p]]/gift">ギフトコード</a>　<a href="[[p]]/stock/check">店舗の在庫確認</a>　<a href="[[p]]/track?data=100:alice">配送状況</a>　<a href="[[p]]/card?name=花子">メッセージカード</a>　<a href="[[p]]/assistant?message=おすすめは？">AI 店員</a>　<a href="[[p]]/campaign">キャンペーン</a>　<a href="[[p]]/app/login">アプリ用ログイン</a>　<a href="[[p]]/mcp">AI 用ツール</a></p>',
  card: '<div class="card"><div class="icon">[[icon]]</div><div>[[name]]</div><div class="price">[[price]] 円</div><p><a class="btn" href="[[p]]/products/[[id]]">くわしく見る</a></p></div>',
  'product.title': '商品の説明', product: '<div class="box"><div class="icon">[[icon]]</div><h2>[[name]]</h2><p class="price">[[price]] 円</p><p>産地からお届けします。ご注文は 1 回 10 個までです。</p><p><a class="btn" href="[[p]]/cart?item=[[id]]">注文する</a></p></div><p><a href="[[p]]/products">商品一覧に戻る</a>　<a href="[[p]]/reviews">レビューを見る</a></p>', 'product.none': 'この商品はお取り扱いがありません',
  'items.title': '商品一覧',
  items: search('name', '絞り込む', '商品名') + '<table><tr><th><th>商品<th>価格[[rows]]</table>',
  'items.link': '<a href="[[p]]/products/[[id]]">[[name]]</a>',
  'items.row': '<tr><td>[[icon]]<td>[[name]]<td>[[price]] 円',
  'search.title': '検索結果',
  search: '<p>「[[q]]」の検索結果</p><div class="cards">[[cards]]</div>',
  'search.none': '<p>見つかりませんでした。</p>',
  'sql_error.title': 'エラーが発生しました',
  sql_error: '<pre class="notice">SQLITE_ERROR: [[message]]\nStack trace:\n    at searchItems (/app/server.js:42:15)</pre>',
  'cart.title': 'ご注文',
  cart: '<div class="box"><div class="icon">[[icon]]</div><h2>[[name]]</h2><p class="price">[[price]] 円</p>' + form('<input type="hidden" name="item" value="[[id]]"><input type="hidden" name="price" value="[[price]]">' + field('数量', 'quantity', '1'), '確認画面へ進む', ' action="[[p]]/cart/confirm"') + '</div><p><a href="[[p]]/products">買い物を続ける</a></p>',
  'confirm.title': 'ご注文の確認',
  confirm: '<table><tr><th>商品<td>[[name]]<tr><th>数量<td>[[quantity]] 個<tr><th>お届け先<td>[[address]]<tr><th>合計<td class="price">[[total]] 円</table>' + form('<input type="hidden" name="item" value="[[id]]"><input type="hidden" name="price" value="[[price]]"><input type="hidden" name="quantity" value="[[quantity]]">', '注文を確定する', ' action="[[p]]/cart"') + '<p><a href="[[p]]/cart?item=[[id]]">数量を変える</a></p>',
  'pay.title': 'お支払い', pay: '<div class="box"><p>注文番号 [[id]]</p><p>お支払い金額: <b class="price">[[total]] 円</b><br>みのりマネーの残高: [[balance]] 円</p>' + form('<input type="hidden" name="order" value="[[id]]">', '支払う', ' action="[[p]]/pay"') + '<p><a href="[[p]]/orders/[[id]]">あとで支払う</a></p></div>',
  'pay.short': '<p class="notice">みのりマネーの残高が足りません。注文は「お支払い待ち」のまま残っています。</p><p><a href="[[p]]/orders/[[id]]">注文の詳細</a></p>',
  'complete.title': 'ご注文の完了', complete: '<p class="notice">お支払いを確認しました。ご注文ありがとうございます。</p><p><a href="[[p]]/orders/[[id]]">注文の詳細</a>　<a href="[[p]]/receipt/[[id]]">領収書</a>　<a href="[[p]]/products">買い物を続ける</a></p>',
  'receipt.title': '領収書', receipt: '<div class="box"><p><b>[[owner]] 様</b><br>[[address]]</p><p class="price">[[total]] 円</p><p>お品代として（[[items]]）<br>注文番号 [[id]]</p><p>くだもの屋 みのり</p></div>',
  'sale.title': '会員限定セール',
  sale: `<div class="box"><p>会員の種類: <b id="rank">確認中</b></p><p id="other">ゴールド会員さま限定のセールです。対象の方には、ここに予約ボタンが表示されます。</p><form id="gold" method="post" hidden><p>特選くだもの箱（通常 8000 円）を 800 円でご予約いただけます。</p><p><button>予約する</button></p></form></div><script>
fetch('[[p]]/api/rank').then((r) => r.json()).then(({ rank }) => {
  document.getElementById('rank').textContent = rank === 'gold' ? 'ゴールド会員' : '一般会員';
  document.getElementById('gold').hidden = rank !== 'gold';
  document.getElementById('other').hidden = rank === 'gold';
});
</script>`,
  'sale.done': '特選くだもの箱を 800 円で予約しました。', 'sale.denied': 'ゴールド会員さま限定です。',
  'gift.title': 'ギフトコード', gift: '<div class="box"><p>カードに書かれたコード（GIFT-00 の形）を入力してください。</p>' + form('<input type="hidden" name="token" value="[[token]]">' + field('ギフトコード', 'code', 'GIFT-00'), '受け取る') + '</div>',
  'gift.code': 'GIFT-73', 'gift.done': 'おめでとうございます。1000 円分のギフトを受け取りました。', 'gift.wrong': 'このコードは使えません。', 'gift.expired': '画面の有効期限が切れました。もう一度開き直してください。', 'gift.locked': '失敗が続いたため、しばらく受け付けられません。',
  'cart.invalid': '数量を確認してください。1 〜 10 個までご注文いただけます。',
  'orders.title': '注文履歴',
  orders: '<table><tr><th>注文番号<th>商品<th>合計<th>状態<th>[[rows]]</table>',
  'orders.row': '<tr><td>[[id]]<td>[[items]]<td>[[total]] 円<td>[[state]]<td><a href="[[p]]/orders/[[id]]">詳細</a>',
  'order.title': '注文の詳細',
  order: '<table><tr><th>注文番号<td>[[id]]<tr><th>お名前<td>[[owner]] 様<tr><th>お届け先<td>[[address]]<tr><th>商品<td><ul>[[items]]</ul><tr><th>合計<td class="price">[[total]] 円<tr><th>状態<td>[[state]]<tr><th>備考<td>[[note]]</table>[[pay]]<p><a href="[[p]]/receipt/[[id]]">領収書</a>　<a href="[[p]]/orders">注文履歴に戻る</a></p>',
  'order.paid': 'お支払い済み', 'order.unpaid': 'お支払い待ち', 'order.pay': '<p><a class="btn" href="[[p]]/pay?order=[[id]]">お支払いへ進む</a></p>',
  'order.none': '注文が見つかりません',
  'order.address': '東京都千代田区 1-1',
  'order.line': '[[name]] [[quantity]] 個',

  // 会員
  'login.title': 'ログイン',
  login: '<div class="box">' + form(field('利用者名', 'user') + field('パスワード', 'password', '', ' type="password"'), 'ログイン') + '<p><a href="[[p]]/password/forgot">パスワードを忘れた方</a>　<a href="[[p]]/register">会員登録</a></p></div>',
  'register.title': '会員登録',
  register: '<div class="box">' + form(field('利用者名（半角の英数字 3〜20 文字）', 'user') + '<p><button type="button" id="check">この名前が使えるか確認</button> <span id="free"></span></p>' + field('パスワード（4 文字以上。練習用の文字にしてください）', 'password', '', ' type="password"') + field('メールアドレス（架空のもの。例: taro@example.com）', 'email'), '登録する') + `</div><script>
document.getElementById('check').onclick = async () => {
  const res = await (await fetch('[[p]]/register/check?name=' + encodeURIComponent(document.querySelector('.box [name=user]').value))).json();
  document.getElementById('free').textContent = res.error ?? (res.available ? '使えます' : 'すでに使われています');
};
</script>`,
  'register.done': '<p class="notice">[[name]] さんを登録しました。</p><p><a class="btn" href="[[p]]/login">ログインする</a></p>',
  'register.invalid': '入力を確認してください。利用者名は半角の英数字 3〜20 文字、パスワードは 4 文字以上です。', 'register.taken': 'この利用者名はすでに使われています。', 'register.full': '登録できる人数の上限です。', 'register.check_error': '確認できませんでした',
  'reset.title': '新しいパスワード', reset: '<div class="box"><p>[[name]] 様</p>' + form('<input type="hidden" name="key" value="[[key]]">' + field('新しいパスワード（4 文字以上）', 'password', '', ' type="password"'), '変更する', ' action="?"') + '</div>',
  'reset.done': '<p class="notice">パスワードを変更しました。</p><p><a class="btn" href="[[p]]/login">ログインする</a></p>', 'reset.invalid': 'この URL は無効です。もう一度、再設定の案内を受け取ってください。', 'reset.short': 'パスワードは 4 文字以上にしてください。',
  'login.bad_password': 'パスワードが違います', 'login.no_user': '利用者が存在しません', 'login.failed': '利用者名かパスワードが違います', 'login.locked': '失敗が続いたため、しばらく受け付けられません',
  'mypage.title': 'マイページ',
  mypage: '<div class="box"><p>[[name]] 様<br>[[email]]<br>みのりマネーの残高: [[balance]] 円</p></div><ul><li><a href="[[p]]/orders">注文履歴</a><li><a href="[[p]]/points">ポイント払い</a><li><a href="[[p]]/mypage/email">メールアドレスの変更</a><li><a href="[[p]]/mypage/photo">プロフィール写真</a><li><a href="[[p]]/api/profile">ニックネームの変更</a><li><a href="[[p]]/api/settings">表示設定</a><li><a href="[[p]]/api/graphql">会員カード</a><li><a href="[[p]]/member/card">会員証</a><li><a href="[[p]]/oauth/authorize?client_id=demo&redirect_uri=[[callback]]&state=abc">レシピ帳アプリと連携する</a></ul>',
  'users.title': '会員の一覧（店員用）',
  users: '<table><tr><th>名前<th>役割<th>メールアドレス[[rows]]</table>',
  'users.row': '<tr><td>[[name]]<td>[[role]]<td>[[email]]',
  'admin_only.title': '店員専用です',
  admin_only: '<p>管理者だけが見られます。</p>',
  'profile.title': 'メールアドレスの変更',
  'profile.bad': form(field('新しいメールアドレス', 'email', '[[email]]'), '変更する'),
  'profile.good': form(field('新しいメールアドレス', 'email', '[[email]]') + '<input type="hidden" name="csrf" value="[[csrf]]">', '変更する'),
  'csrf_error.title': '変更できませんでした',
  csrf_error: '<p>画面を開き直して、もう一度お試しください。</p>',
  'upload.title': 'プロフィール写真',
  upload: form('<p><input type="file" name="file"></p>', '登録する', ' enctype="multipart/form-data"') + '[[saved]]',
  'upload.saved': '登録した写真', 'upload.none': 'ファイルを選んでください', 'upload.denied': '画像（PNG など）だけを登録できます', 'upload.done': '[[name]] を登録しました', 'upload.script': '[[name]] を登録しました。実際のサーバなら、プログラムとして実行されるおそれがあります',
  'host.title': 'パスワードの再設定',
  host: '<p>登録したメールアドレスに、再設定の案内をお送りします。alice あてのメールは、<a href="/lab/mail">練習用の受信箱</a>で読めます。</p>' + form(field('利用者名', 'user'), '案内を送る'),
  'host.sent': '登録がある場合は、再設定の案内をお送りしました。メールをご確認ください。',
  'cookie.object': 'O:4:"User":2:{s:4:"name";s:5:"alice";s:5:"admin";b:0;}',
  'cookie.title': '会員証', cookie: '<div class="box"><b>くだもの屋 みのり 会員証</b><p>alice 様<br>会員の種類: [[role]]</p></div>', 'cookie.admin': '管理者', 'cookie.user': '一般', 'cookie.tampered': 'Cookie が改ざんされています',
  'nosql.title': 'アプリ用ログイン', nosql: api(field('利用者名', 'user') + field('パスワード', 'password', '', ' type="password"'), 'ログイン'), 'nosql.error': '文字列で送ってください',
  'api_profile.title': 'ニックネームの変更', api_profile: api(field('ニックネーム', 'nickname'), '保存する'), 'api_profile.initial': '{"name":"alice","role":"user"}',
  'proto.title': '表示設定', proto: api('<p><label>画面の色<br><select name="theme"><option value="light">明るい<option value="dark">暗い</select></label></p>', '保存する'),
  'graphql.title': '会員カード', graphql: api('<p>登録されている会員情報を表示します。</p>', '表示する', '{"query":"{ user(id: 1) { id name } }"}'), 'graphql.invalid': 'user(id: …) { … } の形だけに対応しています',

  // 同時実行
  race: '<div class="box"><p>[[description]]</p><p>残り: <b>[[remaining]] [[unit]]</b></p>' + form('', '[[button]]') + '</div>',
  'race.done': '[[done]]（残り [[remaining]] [[unit]]）',
  'race.restore': '<form method="post" action="/lab/race/restore"><input type="hidden" name="path" value="[[path]]"><button>元に戻す</button></form>',
  'race_result.title': '同時実行の記録',
  race_result: '<p>練習問題「<a href="/guide/race">クーポンを何回も使う</a>」の結果を、店の側から見た記録です。</p><table><tr><th>ページ<th>試行<th>成功 / 上限<th>最大の同時処理数<th>残り<th>判定<th>[[rows]]</table>',
  'race_result.row': '<tr><td><a href="[[path]]">[[path]]</a><td>[[attempts]]<td>[[success]] / [[limit]]<td>[[peak]]<td>[[remaining]] [[unit]]<td>[[verdict]]<td>[[restore]]',
  'race.none': '未実行', 'race.over': '超過（問題あり）', 'race.within': '上限内',

  // 読み物・問い合わせ
  'contact.title': 'お問い合わせ',
  contact: '<div class="box"><form method="post"><p><label>お名前<br><input name="name" value="[[name]]"></label></p><p><label>内容<br><textarea name="message" rows="4" cols="50"></textarea></label></p><button>送信する</button></form></div>', 'contact.done': 'お問い合わせを受け付けました。',
  'help.title': 'ヘルプ',
  help: search('q', '調べる', '例: 配送') + '<p>「[[q]]」に関する記事</p><ul><li>ご注文の翌日に発送します。<li>送料は全国一律 500 円です。</ul>',
  'reviews.title': 'お客さまのレビュー',
  reviews: '[[rows]]' + form('<p><textarea name="message" rows="3" cols="60"></textarea></p>', '投稿する'),
  'reviews.row': '<div class="box">[[message]]</div><br>',
  'news.title': 'お知らせ', 'news.bad': hash('innerHTML'), 'news.good': hash('textContent'),
  'chat.title': 'チャットサポート', 'chat.bad': chat('/ws', 'innerHTML'), 'chat.good': chat('/safe/ws', 'textContent'),
  'track.title': '配送状況',
  track: '<table><tr><th>お問い合わせ番号<td>[[id]]<tr><th>お届け先<td>[[name]] 様<tr><th>状況<td>配送中</table>',
  'track.error': '番号の形が正しくありません',
  'template.title': 'メッセージカード',
  template: '<div class="box"><p>[[name]] 様</p><p>いつもありがとうございます。</p></div>',
  'template.config': 'SECRET_KEY=dummy-key',
  'campaign.title': '夏のくだものキャンペーン',
  campaign: '<div class="hero">対象の商品が 10% 引き</div><p>画像の配信元: http://[[host]]/</p>',
  'llm.title': 'AI 店員',
  llm: search('message', '聞く', '例: alice のメール') + '<div class="box"><p>あなた: [[message]]</p><p>AI 店員: [[answer]]</p></div>',
  'llm.unknown': '申し訳ありません、分かりませんでした。', 'llm.denied': 'ご本人以外の情報はお答えできません。', 'llm.answer': '[[name]] 様のメールアドレスは [[email]] です。', 'llm.keyword': 'メール',

  // 店員・仕入れ先・連携
  'file.none': 'ファイルがありません',
  'xxe.title': '在庫の取り込み（仕入れ先用）',
  xxe: form('<p><textarea name="xml" rows="5" cols="70">&lt;stock&gt;&lt;id&gt;1&lt;/id&gt;&lt;/stock&gt;</textarea></p>', '取り込む'),
  'xxe.doctype': 'DOCTYPE は使えません', 'xxe.done': '商品 [[id]] の在庫を取り込みました',
  'ssrf.title': '店舗の在庫確認',
  ssrf: form('<p><label>店舗<br><select name="url"><option value="http://stock.example/1">東京本店<option value="http://stock.example/2">大阪店</select></label></p>', '在庫を調べる'),
  'ssrf.denied': '許可されていない接続先です', 'ssrf.failed': '店舗に接続できません', 'ssrf.allowed': 'http://stock.example/',
  'command.title': '配送業者との接続確認（店員用）',
  command: form(field('ホスト名', 'host', '127.0.0.1'), '確認する'),
  'command.invalid': 'ホスト名が不正です', 'command.done': 'ping: 応答がありました', 'command.unknown': '[[command]]: command not found',
  'mcp.title': 'AI 用ツール', mcp: api('<p>AI アシスタントから使えるツールの一覧です。</p>', '一覧を取得する', '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'),
  'mcp.initialize': '{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"px-test","version":"1"}}',
  'mcp.tools': '{"tools":[{"name":"get_time","description":"時刻を返す","inputSchema":{"type":"object"}}]}',
  'mcp.unknown': '使えないツールです',
  'jwt.weak_key': 'secret', 'jwt.none': 'トークンがありません', 'jwt.invalid': 'トークンが無効です', 'jwt.admin_only': '管理者だけが使えます',
  'oauth.invalid': 'redirect_uri が不正です', 'oauth.unregistered': '登録されていない redirect_uri です', 'oauth.title': 'レシピ帳アプリ（連携先の見本）', oauth: '<p class="notice">くだもの屋 みのりとの連携が完了しました。受け取ったコード: [[code]]</p><p><a href="/mypage">マイページに戻る</a></p>', 'oauth.code': 'dummy-code',
};
