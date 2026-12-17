//! セッション維持: ログアウトの検知と再ログイン、トークンの差し替え、失敗が続いたときの停止。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use px_proxy::http1::{BodyKind, Conn};
use px_proxy::intruder::{AttackPlan, AttackType};
use px_proxy::session::{HeaderRule, SessionRequest, SessionSettings, TokenRule};
use px_proxy::{CertAuthority, Origin, OutgoingRequest, ProjectSettings, ProxyContext};
use px_store::{FlowSource, NewFlow, header_value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Default)]
struct App {
    logins: AtomicUsize,
    pages: AtomicUsize,
    /// sid がこれより小さいセッションは無効
    valid_from: AtomicUsize,
}

/// /login で sid=<回数> を渡し、/form で 1 回だけ使えるトークンを渡し、/save でその両方を確かめるサーバ。
async fn start(app: Arc<App>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let app = app.clone();
            tokio::spawn(async move {
                let mut conn = Conn::new(socket);
                let head = conn.read_request_head().await.unwrap().unwrap();
                let body = conn.read_body(BodyKind::for_request(&head).unwrap()).await.unwrap();
                let body = String::from_utf8(body.decoded.unwrap_or(body.raw)).unwrap();
                let raw = String::from_utf8(head.raw.clone()).unwrap();
                let sid = header_value(&raw, "cookie").and_then(|c| c.split("sid=").nth(1)).and_then(|s| s.split(';').next()?.parse::<usize>().ok());
                let logged_in = sid.is_some_and(|s| s >= app.valid_from.load(Ordering::SeqCst));
                let (extra, text) = if head.target == "/login" {
                    let n = app.logins.fetch_add(1, Ordering::SeqCst) + 1;
                    (format!("Set-Cookie: sid={n}; Path=/\r\n"), "welcome".to_string())
                } else if !logged_in {
                    (String::new(), "please log in".into())
                } else if head.target == "/form" {
                    let n = app.pages.fetch_add(1, Ordering::SeqCst) + 1;
                    (String::new(), format!("<input type=\"hidden\" name=\"csrf\" value=\"t{n}\">"))
                } else {
                    let expected = format!("csrf=t{}", app.pages.load(Ordering::SeqCst));
                    let result = if body.split('&').any(|p| p == expected) { "saved" } else { "bad token" };
                    (String::new(), format!("{result} {} {body}", header_value(&raw, "x-env").unwrap_or("-")))
                };
                let res = format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
                let _ = conn.io.write_all(res.as_bytes()).await;
            });
        }
    });
    origin
}

fn context(tmp: &tempfile::TempDir, origin: &str, token_page: bool) -> Arc<ProxyContext> {
    let ctx = ProxyContext::new(Arc::new(CertAuthority::load_or_create(tmp.path().join("ca")).unwrap())).unwrap();
    let request = |text: &str| SessionRequest { origin: origin.into(), text: text.into() };
    let session = SessionSettings {
        enabled: true,
        hosts: "127.0.0.1".into(),
        repeater: true,
        logged_out: "please log in".into(),
        login: vec![request("POST /login HTTP/1.1\nHost: x\n\nuser=a")],
        token_page: if token_page { request("GET /form HTTP/1.1\nHost: x\n\n") } else { SessionRequest::default() },
        headers: vec![HeaderRule { name: "X-Env".into(), value: "test".into(), ..Default::default() }],
        tokens: vec![TokenRule { name: "csrf".into(), ..Default::default() }],
        ..Default::default()
    };
    assert!(session.errors().is_empty());
    ctx.set_settings(ProjectSettings { session, ..Default::default() });
    ctx
}

fn save_request(origin: &str) -> OutgoingRequest {
    OutgoingRequest {
        origin: Origin::parse(origin).unwrap(),
        head: b"POST /save HTTP/1.1\nHost: x\nCookie: sid=0; lang=ja\nContent-Type: application/x-www-form-urlencoded\n\n".to_vec(),
        body: b"name=a&csrf=old".to_vec(),
        fix_content_length: true,
    }
}

fn body(flow: &NewFlow) -> String {
    String::from_utf8(flow.res_body.clone()).unwrap()
}

#[tokio::test]
async fn logs_in_again_and_refreshes_one_time_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Arc::new(App::default());
    app.valid_from.store(1, Ordering::SeqCst);
    let origin = start(app.clone()).await;
    let ctx = context(&tmp, &origin, true);
    let (flow, _) = ctx.send_with_session(save_request(&origin), FlowSource::Repeater, &[]).await.unwrap();
    assert_eq!(body(&flow), "saved test name=a&csrf=t1");
    assert!(String::from_utf8_lossy(&flow.req_head).contains("Cookie: sid=1; lang=ja"), "他の Cookie は残す");

    // サーバ側でセッションが切れたら、もう一度ログインする
    app.valid_from.store(2, Ordering::SeqCst);
    let (flow, _) = ctx.send_with_session(save_request(&origin), FlowSource::Repeater, &[]).await.unwrap();
    assert_eq!(body(&flow), "saved test name=a&csrf=t2");
    assert_eq!(app.logins.load(Ordering::SeqCst), 2);

    // 並列で送っても、トークンの取得と送信が 1 組ずつになる。ペイロードは上書きしない
    let template = "POST /save HTTP/1.1\nHost: x\nCookie: sid=0\nContent-Type: application/x-www-form-urlencoded\n\nname=§a§&csrf=§old§";
    let payloads = vec![(0..6).map(|n| format!("payload{n}")).collect()];
    let rules = px_proxy::response_analysis::ResponseRules { extract: "^.*(?s:.*)\n(saved|bad token)".into(), ..Default::default() };
    let plan = AttackPlan::new(Origin::parse(&origin).unwrap(), template.into(), None, payloads, AttackType::Sniper, true)
        .unwrap()
        .with_analysis(rules.compile().unwrap(), false);
    let (_cancel, rx) = watch::channel(false);
    let (tx, mut results) = tokio::sync::mpsc::unbounded_channel();
    plan.run(ctx, 4, Duration::ZERO, rx, |r| tx.send(r).unwrap()).await.unwrap();
    let mut count = 0;
    while let Ok(r) = results.try_recv() {
        let expected = if r.payloads[0].0 == 1 { "saved" } else { "bad token" };
        assert_eq!(r.analysis.unwrap().extracted, [expected], "{:?}", r.payloads);
        count += 1;
    }
    assert_eq!(count, 12);
}

#[tokio::test]
async fn stops_logging_in_after_repeated_failures_and_ignores_other_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Arc::new(App::default());
    app.valid_from.store(usize::MAX, Ordering::SeqCst);
    let origin = start(app.clone()).await;
    let ctx = context(&tmp, &origin, false);
    for _ in 0..6 {
        let (flow, _) = ctx.send_with_session(save_request(&origin), FlowSource::Repeater, &[]).await.unwrap();
        assert_eq!(body(&flow), "please log in");
    }
    assert_eq!(app.logins.load(Ordering::SeqCst), 3, "失敗が続いたらログインを試さない");
    assert!(ctx.relogin_stopped());
    ctx.allow_relogin();
    assert!(!ctx.relogin_stopped());

    // 対象外のホストと、対象にしていない送信元は何も変えない
    let other = origin.replace("127.0.0.1", "localhost");
    let mut settings = ctx.settings().source.clone();
    settings.hosts = "127.0.0.1 localhost".into();
    settings.session.intruder = false;
    ctx.set_settings(settings);
    for (to, source) in [(&other, FlowSource::Repeater), (&origin, FlowSource::Intruder)] {
        let (flow, _) = ctx.send_with_session(save_request(to), source, &[]).await.unwrap();
        assert_eq!(flow.error, None);
        assert!(!String::from_utf8_lossy(&flow.req_head).contains("X-Env"));
    }
    assert_eq!(app.logins.load(Ordering::SeqCst), 3);
}
