//! 権限チェック: 利用者ごとに送り直した応答の判定と、送ってはいけない通信を送らないこと。

use std::sync::{Arc, Mutex};

use px_proxy::access_check::{self, AccessCheckSettings, AccessTarget, Identity, Verdict};
use px_proxy::http1::Conn;
use px_proxy::{CertAuthority, Origin, ProjectSettings, ProxyContext, ScopeRule};
use px_store::{FlowSource, Project, header_value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

type Received = Arc<Mutex<Vec<String>>>;

/// /mine は本人だけ、/leak はログインしていれば誰でも、/public は誰でも同じ内容を返す。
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
                let raw = String::from_utf8(head.raw.clone()).unwrap();
                let user = header_value(&raw, "cookie").unwrap_or("");
                let secret = "order 1 address tokyo phone 0312345678 total 5000 yen items apple banana";
                let (status, body) = match (head.target.as_str(), user) {
                    ("/public", _) | ("/leak", "sid=a" | "sid=b") | ("/mine", "sid=a") => ("200 OK", secret),
                    ("/mine", "sid=b") => ("200 OK", "you have nothing here"),
                    _ => ("403 Forbidden", "forbidden"),
                };
                let res = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = conn.io.write_all(res.as_bytes()).await;
            });
        }
    });
    origin
}

#[tokio::test]
async fn compares_identities_and_never_sends_unsafe_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let received = Received::default();
    let origin = start(received.clone()).await;
    let ctx = ProxyContext::new(Arc::new(CertAuthority::load_or_create(tmp.path().join("ca")).unwrap())).unwrap();
    let project = Project::create(tmp.path().join("access.pxproj"), None).unwrap();
    ctx.set_sink(Some(project.sink()));
    let mut settings = ProjectSettings {
        access_check: AccessCheckSettings { interval_ms: 0, ..Default::default() },
        ..Default::default()
    };
    settings.scope.include.push(ScopeRule { host: "127.0.0.1".into(), ..Default::default() });
    settings.access_check.identities.push(Identity { name: "B".into(), headers: "Cookie: sid=b".into(), ..Default::default() });
    settings.access_check.identities.push(Identity { enabled: false, name: "無効".into(), ..Default::default() });
    ctx.set_settings(settings);

    let target = |id: i64, method: &str, path: &str, cookie: &str| AccessTarget {
        flow_id: id,
        origin: origin.clone(),
        method: method.into(),
        target: path.into(),
        head: format!("{method} {path} HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n").into_bytes(),
        body: Vec::new(),
    };
    let targets = vec![
        target(1, "GET", "/mine", "sid=a"),
        target(2, "GET", "/leak", "sid=a"),
        target(3, "GET", "/public", "sid=a"),
        target(4, "GET", "/mine", "sid=expired"),
        target(5, "GET", "/logout", "sid=a"),
        target(6, "POST", "/mine", "sid=a"),
    ];
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_cancel, cancel_rx) = watch::channel(false);
    access_check::run(ctx.clone(), targets, cancel_rx, |r| tx.send(r).unwrap()).await;
    drop(tx);
    let mut results = Vec::new();
    let mut recorded = Vec::new();
    while let Some(r) = rx.recv().await {
        recorded.extend([r.base.0, r.sent.0].into_iter().flatten());
        results.push((r.source_flow, r.identity, r.verdict));
    }
    use Verdict::*;
    let expected: Vec<(i64, String, Verdict)> = [
        (1, "未ログイン", Denied),
        (1, "B", Different),
        (2, "未ログイン", Denied),
        (2, "B", Same),
        (3, "未ログイン", Same),
        (3, "B", Same),
        (4, "未ログイン", Unknown),
        (4, "B", Unknown),
        (5, "", Skipped),
        (6, "", Skipped),
    ]
    .map(|(id, name, v)| (id, name.to_string(), v))
    .to_vec();
    assert_eq!(results, expected);
    let sent = received.lock().unwrap().clone();
    assert_eq!(sent.len(), 12, "通信ごとに、元の認証情報と 2 人の利用者で送る: {sent:?}");
    assert!(!sent.iter().any(|r| r.contains("logout") || r.starts_with("POST")), "{sent:?}");

    // ログに残り、発生元が分かる
    ctx.set_sink(None);
    let dir = project.dir().to_path_buf();
    project.close();
    let reader = Project::open(dir, None).unwrap().reader().unwrap();
    assert_eq!(reader.detail(recorded[0]).unwrap().unwrap().summary.source, FlowSource::AccessCheck);

    // 最初から中止していれば 1 件も送らない
    let before = received.lock().unwrap().len();
    let (_cancel, cancelled) = watch::channel(true);
    access_check::run(ctx, vec![target(1, "GET", "/mine", "sid=a")], cancelled, |_| panic!("送らない")).await;
    assert_eq!(received.lock().unwrap().len(), before);
}
