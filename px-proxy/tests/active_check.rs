//! 能動チェック: 判定と、送ってはいけない通信・送りすぎを防ぐこと。

use std::sync::{Arc, Mutex};

use px_proxy::access_check::AccessTarget;
use px_proxy::active_check::{self, CheckConfig, CheckKind, CheckRow, Finding, Probe};
use px_proxy::http1::{BodyKind, Conn};
use px_proxy::{CertAuthority, Origin, ProjectSettings, ProxyContext, ScopeRule};
use px_store::codec::url_decode;
use px_store::{FlowSource, Project};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

type Received = Arc<Mutex<Vec<String>>>;

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// 名前が `value` の商品を探す SQL の代わり。値を引用符で囲まずに / 囲んで埋め込んだときの解釈をまねる。None は構文エラー。
fn like_sql(value: &str, number: bool) -> Option<String> {
    let value = if number {
        let (a, b) = value.split_once('-').unwrap_or((value, "0"));
        (a.parse::<i64>().ok()? - b.parse::<i64>().ok()?).to_string()
    } else {
        // 連結と、引用符そのものを表す ''
        value.replace("'||'", "").replace("''", "’")
    };
    match value.as_str() {
        "5" | "apple" => Some("apple 100 yen from aomori".into()),
        v if v.contains('\'') => None,
        _ => Some("no items".into()),
    }
}

fn normalize(s: &str) -> String {
    s.replace('＜', "<").replace('＞', ">")
}

/// 経路ごとにふるまいを変えるサーバ。
async fn start(received: Received) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let received = received.clone();
            tokio::spawn(async move {
                let mut conn = Conn::new(socket);
                let head = conn.read_request_head().await.unwrap().unwrap();
                received.lock().unwrap().push(format!("{} {}", head.method, head.target));
                let sent_body = conn.read_body(BodyKind::for_request(&head).unwrap()).await.unwrap();
                let sent_body = String::from_utf8(sent_body.decoded().to_vec()).unwrap();
                if !sent_body.is_empty() {
                    received.lock().unwrap().push(sent_body.clone());
                }
                let (path, query) = head.target.split_once('?').unwrap_or((&head.target, ""));
                let q = query.strip_prefix("q=").map(|v| String::from_utf8_lossy(&url_decode(v.as_bytes())).into_owned()).unwrap_or_default();
                let mut extra = String::new();
                let (status, body) = match path {
                    // 値を SQL に埋め込む。/item は数値、/silent はエラーを隠す
                    "/item" | "/find" | "/silent" => match like_sql(&q, path == "/item") {
                        Some(found) => ("200 OK", found),
                        None if path == "/silent" => ("200 OK", "no items".into()),
                        None => ("500 Internal Server Error", "SQL syntax error".into()),
                    },
                    // 値をデータとしてだけ使う
                    "/bound" => ("200 OK", if q == "apple" { "apple 100 yen from aomori".into() } else { format!("no items for {}", escape(&q)) }),
                    "/template" => ("200 OK", format!("hello {}", q.replace("${913*977}", "892001"))),
                    "/ping" => ("200 OK", if q.contains("&echo $((913*977))") { "pong 892001".into() } else { "pong".to_string() }),
                    "/file" => ("200 OK", if q.ends_with("../etc/passwd") { "root:x:0:0:root:/root:/bin/sh".into() } else { "manual".to_string() }),
                    "/go" | "/go-local" => {
                        extra = format!("Location: {}\r\n", if path == "/go" || !q.contains("//") { &q } else { "/" });
                        ("302 Found", String::new())
                    }
                    "/lang" => {
                        extra = format!("X-Lang: {q}\r\n");
                        ("200 OK", "ok".into())
                    }
                    // 負の数量だけ断る
                    "/order" => {
                        if sent_body.contains(r#""quantity":-"#) { ("400 Bad Request", "bad quantity".into()) } else { ("200 OK", "ordered".into()) }
                    }
                    "/double" => ("200 OK", format!("<p>{}</p>", String::from_utf8_lossy(&url_decode(escape(&q).as_bytes())))),
                    // 同時に送ると、どれも成功してしまう
                    "/coupon" => ("200 OK", "coupon applied".to_string()),
                    "/orders/5" => ("200 OK", "order 5 of alice: address tokyo phone 0312345678 total 5000".to_string()),
                    "/orders/4" => ("200 OK", "order 4 of bob: address osaka 0698765432 items pear grape melon".to_string()),
                    "/.git/HEAD" => ("200 OK", "ref: refs/heads/main".to_string()),
                    "/admin" => ("403 Forbidden", "forbidden".to_string()),
                    // そのまま埋め込む
                    "/search" => ("200 OK", format!("<p>result for {q}</p>")),
                    // 正しくエスケープする
                    "/safe" => ("200 OK", format!("<p>result for {}</p>", escape(&normalize(&q)))),
                    // エスケープした後で全角を半角にする（順序の誤り）
                    "/norm" => ("200 OK", format!("<p>result for {}</p>", normalize(&escape(&q)))),
                    _ => ("404 Not Found", "not found".to_string()),
                };
                let res = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}", body.len());
                let _ = conn.io.write_all(res.as_bytes()).await;
            });
        }
    });
    origin
}

/// 落とす順序が大事: 書き込み先を持つ `ctx` → `project` → 一時フォルダ。
struct Fixture {
    ctx: Arc<ProxyContext>,
    project: Project,
    origin: Origin,
    received: Received,
    _tmp: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let received = Received::default();
    let origin = start(received.clone()).await;
    let ctx = ProxyContext::new(Arc::new(CertAuthority::load_or_create(tmp.path().join("ca")).unwrap())).unwrap();
    let project = Project::create(tmp.path().join("check.pxproj"), None).unwrap();
    ctx.set_sink(Some(project.sink()));
    let mut settings = ProjectSettings::default();
    settings.scope.include.push(ScopeRule { host: "127.0.0.1".into(), ..Default::default() });
    ctx.set_settings(settings);
    Fixture { ctx, project, origin, received, _tmp: tmp }
}

impl Fixture {
    fn target(&self, id: i64, method: &str, path: &str) -> AccessTarget {
        AccessTarget {
            flow_id: id,
            origin: self.origin.clone(),
            method: method.into(),
            target: path.into(),
            head: format!("{method} {path} HTTP/1.1\r\nHost: x\r\nCookie: sid=a\r\n\r\n").into_bytes(),
            body: Vec::new(),
        }
    }

    async fn run(&self, targets: Vec<AccessTarget>, kind: CheckKind, allow_updates: bool) -> Vec<CheckRow> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (_cancel, cancel_rx) = watch::channel(false);
        let config = CheckConfig { kind, allow_updates, interval_ms: 0 };
        active_check::run(self.ctx.clone(), targets, config, cancel_rx, |r| tx.send(r).unwrap()).await;
        drop(tx);
        let mut rows = Vec::new();
        while let Some(r) = rx.recv().await {
            rows.push(r);
        }
        rows
    }

    fn sent(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

fn summary(rows: &[CheckRow]) -> Vec<(String, Finding)> {
    rows.iter().map(|r| (r.label.clone(), r.finding)).collect()
}

#[tokio::test]
async fn race_sends_only_when_updates_are_allowed() {
    let f = fixture().await;
    let rows = f.run(vec![f.target(1, "POST", "/coupon")], CheckKind::Race { count: 5 }, false).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].finding, Finding::Skipped);
    assert_eq!(f.sent(), 0, "更新系は許可しないと送らない");

    let rows = f.run(vec![f.target(1, "POST", "/coupon")], CheckKind::Race { count: 5 }, true).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].finding, Finding::Interesting, "{}", rows[0].detail);
    assert!(rows[0].detail.contains("5/5"), "{}", rows[0].detail);
    assert_eq!(f.sent(), 5);

    // 上限より多く頼んでも上限まで。DELETE とログアウトは許可しても送らない
    let before = f.sent();
    let rows = f.run(vec![f.target(2, "DELETE", "/coupon"), f.target(3, "POST", "/logout")], CheckKind::Race { count: 1000 }, true).await;
    assert!(rows.iter().all(|r| r.finding == Finding::Skipped));
    assert_eq!(f.sent(), before);
    let rows = f.run(vec![f.target(1, "GET", "/coupon")], CheckKind::Race { count: 1000 }, false).await;
    assert_eq!(rows[0].finding, Finding::Interesting);
    assert_eq!(f.sent() - before, active_check::MAX_RACE);
}

#[tokio::test]
async fn sequential_ids_flag_other_peoples_resources() {
    let f = fixture().await;
    let rows = f.run(vec![f.target(1, "GET", "/orders/5"), f.target(2, "GET", "/orders/abc")], CheckKind::SequentialId { range: 1 }, false).await;
    let expected = vec![
        ("ID 5 → 4".to_string(), Finding::Interesting),
        ("ID 5 → 6".to_string(), Finding::Normal),
        ("連番 ID".to_string(), Finding::Unknown),
    ];
    assert_eq!(summary(&rows), expected);
    assert!(rows[0].url.ends_with("/orders/4"));
    // 基準 1 + 前後 2、ID の無い通信は元が 404 なので基準だけ
    assert_eq!(f.sent(), 4);

    // 送った通信は「能動チェック」として記録される
    let id = rows[0].flow_id.unwrap();
    f.ctx.set_sink(None);
    let dir = f.project.dir().to_path_buf();
    let Fixture { project, .. } = f;
    project.close();
    let reader = Project::open(dir, None).unwrap().reader().unwrap();
    assert_eq!(reader.detail(id).unwrap().unwrap().summary.source, FlowSource::Check);
}

#[tokio::test]
async fn hidden_paths_are_requested_once_per_host() {
    let f = fixture().await;
    let paths = [".git/HEAD", "/admin", "# コメント", "", "/logout", "/nothing"].map(String::from).to_vec();
    // 同じホストの通信が 2 件あっても 1 回ずつ
    let targets = vec![f.target(1, "GET", "/a"), f.target(2, "GET", "/b")];
    let rows = f.run(targets, CheckKind::HiddenPaths { paths }, false).await;
    let expected = vec![
        ("/.git/HEAD".to_string(), Finding::Interesting),
        ("/admin".to_string(), Finding::Interesting),
        ("/logout".to_string(), Finding::Skipped),
        ("/nothing".to_string(), Finding::Normal),
    ];
    assert_eq!(summary(&rows), expected);
    assert_eq!(f.sent(), 3);
}

#[tokio::test]
async fn symbols_and_fullwidth_find_unescaped_output() {
    let f = fixture().await;
    let targets = vec![f.target(1, "GET", "/search?q=abc"), f.target(2, "GET", "/safe?q=abc")];
    let rows = f.run(targets, CheckKind::Symbols, false).await;
    let n = |l: &str, f: Finding| (l.to_string(), f);
    use Finding::{Interesting as I, Normal as N};
    // Cookie も調べるが、反射しない
    assert_eq!(summary(&rows), vec![n("Query q", I), n("Cookie sid", N), n("Query q", N), n("Cookie sid", N)]);
    assert!(rows[0].detail.contains('<'), "{}", rows[0].detail);

    // エスケープの後で全角を半角にするサーバは、全角の記号だけ素の記号に戻る
    let rows = f.run(vec![f.target(3, "GET", "/norm?q=abc"), f.target(4, "GET", "/safe?q=abc")], CheckKind::Encoding, false).await;
    let expected = vec![
        n("Query q（素）", N),
        n("Query q（全角）", I),
        n("Query q（二重エンコード）", N),
        n("Query q（冗長な UTF-8）", N),
        n("Cookie sid（素）", N),
        n("Cookie sid（全角）", N),
        n("Cookie sid（URL エンコード）", N),
        n("Query q（素）", N),
        n("Query q（全角）", N),
        n("Query q（二重エンコード）", N),
        n("Query q（冗長な UTF-8）", N),
        n("Cookie sid（素）", N),
        n("Cookie sid（全角）", N),
        n("Cookie sid（URL エンコード）", N),
    ];
    assert_eq!(summary(&rows), expected);

    // エスケープの後でもう一度デコードするサーバは、二重エンコードだけ素の記号に戻る
    let rows = f.run(vec![f.target(5, "GET", "/double?q=abc")], CheckKind::Encoding, false).await;
    assert_eq!(rows.iter().filter(|r| r.finding == I).map(|r| r.label.as_str()).collect::<Vec<_>>(), ["Query q（二重エンコード）"]);
}

#[tokio::test]
async fn injection_flags_values_that_are_not_treated_as_data() {
    let f = fixture().await;
    let check = async |path: &str, probe: Probe| {
        let mut rows = f.run(vec![f.target(1, "GET", path)], CheckKind::Injection { probes: vec![probe] }, false).await;
        rows.retain(|r| r.label.starts_with("Query"));
        assert_eq!(rows.len(), 1, "{path} {probe:?}");
        rows.remove(0)
    };
    for (path, probe, expected) in [
        ("/item?q=5", Probe::Sql, "5-0 は元と同じ応答"),
        ("/find?q=apple", Probe::Sql, "2 つでは出ません"),
        ("/silent?q=apple", Probe::Sql, "ap'||'ple では元と同じ応答"),
        ("/template?q=bob", Probe::Expression, "テンプレート"),
        ("/ping?q=host", Probe::Command, "OS コマンド"),
        ("/file?q=manual.txt", Probe::Path, "/etc/passwd の内容"),
        ("/go?q=/home", Probe::Redirect, "外部サイトへ転送"),
        ("/lang?q=ja", Probe::Header, "X-Pxz-Check"),
    ] {
        let row = check(path, probe).await;
        assert_eq!(row.finding, Finding::Interesting, "{path}: {}", row.detail);
        assert!(row.detail.contains(expected), "{path}: {}", row.detail);
        assert!(row.flow_id.is_some());
    }
    // 値をデータとして扱うサーバ・式をそのまま反射するサーバ・自サイトにだけ転送するサーバでは何も出さない
    for (path, probe) in [
        ("/bound?q=apple", Probe::Sql),
        ("/bound?q=5", Probe::Sql),
        ("/search?q=abc", Probe::Expression),
        ("/search?q=abc", Probe::Command),
        ("/bound?q=a.txt", Probe::Path),
        ("/go-local?q=/home", Probe::Redirect),
        ("/search?q=abc", Probe::Header),
    ] {
        let row = check(path, probe).await;
        assert_eq!(row.finding, Finding::Normal, "{path} {probe:?}: {}", row.detail);
    }

    // 元の通信が失敗するなら、値を変えたものは送らない
    let before = f.sent();
    let rows = f.run(vec![f.target(1, "GET", "/none?q=1")], CheckKind::Injection { probes: Probe::ALL.to_vec() }, false).await;
    assert_eq!(rows.iter().map(|r| r.finding).collect::<Vec<_>>(), [Finding::Unknown]);
    assert_eq!(f.sent() - before, 1);
}

#[tokio::test]
async fn tampering_changes_only_business_values_and_needs_permission() {
    let f = fixture().await;
    let mut order = f.target(1, "POST", "/order");
    order.body = br#"{"item":"apple","quantity":1,"price":100}"#.to_vec();
    order.head = format!("POST /order HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", order.body.len()).into_bytes();
    let rows = f.run(vec![order.clone()], CheckKind::Tamper, false).await;
    assert_eq!(rows.iter().map(|r| r.finding).collect::<Vec<_>>(), [Finding::Skipped]);
    assert_eq!(f.sent(), 0);

    let rows = f.run(vec![order], CheckKind::Tamper, true).await;
    let list: Vec<_> = rows.iter().map(|r| (r.label.as_str(), r.finding)).collect();
    use Finding::{Interesting as I, Normal as N};
    let (q, p) = ("JSON quantity（金額・数量）", "JSON price（金額・数量）");
    assert_eq!(list, [(q, N), (q, I), (q, I), (p, I), (p, I), (p, I)]);
    assert!(rows[0].detail.starts_with("1 → -1: 400"), "{}", rows[0].detail);
    // JSON の数値は数値のまま、1 か所だけを変える
    let received = f.received.lock().unwrap().clone();
    assert!(received.contains(&r#"{"item":"apple","quantity":1,"price":-1}"#.to_string()), "{received:?}");
}

#[tokio::test]
async fn reaching_the_limit_is_reported() {
    let f = fixture().await;
    let targets = (0..active_check::MAX_REQUESTS as i64 / 50 + 1).map(|i| f.target(i, "GET", "/coupon")).collect();
    let rows = f.run(targets, CheckKind::Race { count: 50 }, false).await;
    assert_eq!(f.sent(), active_check::MAX_REQUESTS);
    let last = rows.last().unwrap();
    assert_eq!((last.label.as_str(), last.finding), ("上限", Finding::Skipped));
}

#[tokio::test]
async fn out_of_scope_and_cancelled_checks_send_nothing() {
    let f = fixture().await;
    let mut outside = f.target(1, "GET", "/orders/5");
    outside.origin = Origin::parse("http://example.invalid").unwrap();
    let rows = f.run(vec![outside], CheckKind::SequentialId { range: 3 }, false).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].finding, Finding::Skipped);

    let (_cancel, cancelled) = watch::channel(true);
    let config = CheckConfig { kind: CheckKind::Race { count: 5 }, allow_updates: true, interval_ms: 0 };
    active_check::run(f.ctx.clone(), vec![f.target(1, "POST", "/coupon")], config, cancelled, |_| panic!("送らない")).await;
    assert_eq!(f.sent(), 0);
}
