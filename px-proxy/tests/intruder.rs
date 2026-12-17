use std::sync::Arc;
use std::time::Duration;

use px_proxy::http1::{BodyKind, Conn};
use px_proxy::intruder::{AttackPlan, AttackType};
use px_proxy::response_analysis::ResponseRules;
use px_proxy::{CertAuthority, Origin, ProxyContext};
use px_store::{FlowSource, Project};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, timeout};

fn context(tmp: &tempfile::TempDir) -> Arc<ProxyContext> {
    let ca = Arc::new(CertAuthority::load_or_create(tmp.path().join("ca")).unwrap());
    ProxyContext::new(ca).unwrap()
}

#[tokio::test]
async fn sends_payloads_repairs_length_and_records_results() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = context(&tmp);
    let project = Project::create(tmp.path().join("intruder.pxproj"), None).unwrap();
    ctx.set_sink(Some(project.sink()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let mut received = Vec::new();
        for _ in 0..3 {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = Conn::new(socket);
            let head = conn.read_request_head().await.unwrap().unwrap();
            let body = conn.read_body(BodyKind::for_request(&head).unwrap()).await.unwrap();
            let body = body.decoded.unwrap_or(body.raw);
            received.push((head.target, body));
            conn.io
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
        received
    });
    let plan = AttackPlan::new(
        origin,
        "POST /?q=§old§ HTTP/1.1\nHost: localhost\nContent-Length: 1\n\nx=§old§".into(),
        None,
        vec![vec!["a".into(), "longer".into(), "".into()]],
        AttackType::BatteringRam,
        true,
    )
    .unwrap();
    let (_cancel, rx) = watch::channel(false);
    let mut results = Vec::new();
    // run の callback は Fn。送信完了を受け取る側で蓄積する。
    let (tx, mut rx_results) = mpsc::unbounded_channel();
    plan.run(ctx.clone(), 1, Duration::ZERO, rx, |r| {
        tx.send(r).unwrap();
    })
    .await
    .unwrap();
    while let Ok(r) = rx_results.try_recv() {
        results.push(r);
    }
    assert_eq!(
        server.await.unwrap(),
        [
            ("/?q=a".into(), b"x=a".to_vec()),
            ("/?q=longer".into(), b"x=longer".to_vec()),
            ("/?q=".into(), b"x=".to_vec())
        ]
    );
    assert_eq!(
        results
            .iter()
            .map(|r| (r.number, r.status, r.response_len, r.error.as_deref()))
            .collect::<Vec<_>>(),
        [(1, Some(201), 2, None), (2, Some(201), 2, None), (3, Some(201), 2, None)]
    );
    ctx.set_sink(None);
    let dir = project.dir().to_path_buf();
    project.close();
    let reopened = Project::open(dir, None).unwrap();
    let reader = reopened.reader().unwrap();
    for r in results {
        let d = reader.detail(r.flow_id.unwrap()).unwrap().unwrap();
        assert_eq!(d.summary.source, FlowSource::Intruder);
        assert_eq!(d.res_body, b"ok");
    }
}

#[tokio::test]
async fn concurrency_interval_and_cancellation_close_all_in_flight_connections() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = context(&tmp);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let plan = AttackPlan::new(
        origin,
        "GET /§id§ HTTP/1.1\nHost: localhost\n\n".into(),
        None,
        vec![(0..10).map(|i| i.to_string()).collect()],
        AttackType::Sniper,
        true,
    )
    .unwrap();
    let (cancel, rx) = watch::channel(false);
    let run = tokio::spawn(plan.run(ctx, 2, Duration::from_millis(80), rx, |_| panic!("応答前に中止する")));
    let mut sockets = Vec::new();
    let mut arrivals = Vec::new();
    for _ in 0..2 {
        let (socket, _) = timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
        sockets.push(socket);
        arrivals.push(Instant::now());
    }
    assert!(
        arrivals[1].duration_since(arrivals[0]) >= Duration::from_millis(65),
        "送信開始の間隔を空ける"
    );
    assert!(
        timeout(Duration::from_millis(100), listener.accept()).await.is_err(),
        "並列数 2 を超えて送らない"
    );
    cancel.send(true).unwrap();
    timeout(Duration::from_secs(2), run).await.unwrap().unwrap().unwrap();
    for mut socket in sockets {
        let mut sent_request = Vec::new();
        timeout(Duration::from_secs(2), socket.read_to_end(&mut sent_request))
            .await
            .unwrap()
            .unwrap();
        assert!(sent_request.starts_with(b"GET /"), "送信中のソケットが閉じられた");
    }
    assert!(
        timeout(Duration::from_millis(100), listener.accept()).await.is_err(),
        "中止後に次を送らない"
    );
}

#[tokio::test]
async fn invalid_requests_report_errors_without_stopping_remaining_attempts() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = context(&tmp);
    ctx.set_settings(px_proxy::ProjectSettings {
        mock_servers: vec![px_proxy::MockServer {
            host: "test.invalid".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let plan = AttackPlan::new(
        Origin::parse("http://test.invalid").unwrap(),
        "§GET§ / HTTP/1.1\nHost: test.invalid\n\n".into(),
        None,
        vec![vec!["\u{1}".into(), "GET".into()]],
        AttackType::Sniper,
        true,
    )
    .unwrap();
    let (_cancel, rx) = watch::channel(false);
    let (tx, mut results) = mpsc::unbounded_channel();
    plan.run(ctx, 1, Duration::ZERO, rx, |r| {
        tx.send(r).unwrap();
    })
    .await
    .unwrap();
    let bad = results.recv().await.unwrap();
    let good = results.recv().await.unwrap();
    assert!(bad.error.is_some() && bad.flow_id.is_none());
    assert_eq!((good.number, good.status, good.error), (2, Some(200), None));
}

#[tokio::test]
async fn baseline_is_sent_first_and_responses_are_analyzed() {
    let tmp = tempfile::tempdir().unwrap();
    let ctx = context(&tmp);
    ctx.set_settings(px_proxy::ProjectSettings {
        mock_servers: vec![px_proxy::MockServer {
            host: "app.test".into(),
            routes: vec![px_proxy::MockRoute { body: "<p>hello {{query.q}}</p>".into(), ..Default::default() }],
            ..Default::default()
        }],
        ..Default::default()
    });
    let rules = ResponseRules { extract: "hello ([^<]+)".into(), ..Default::default() };
    let plan = AttackPlan::new(
        Origin::parse("http://app.test").unwrap(),
        "GET /?q=§bob§ HTTP/1.1\nHost: app.test\n\n".into(),
        None,
        vec![vec!["alice".into(), "%3Cb%3Ex%3C/b%3E".into()]],
        AttackType::Sniper,
        true,
    )
    .unwrap()
    .with_analysis(rules.compile().unwrap(), true);
    let (_cancel, rx) = watch::channel(false);
    let (tx, mut received) = mpsc::unbounded_channel();
    plan.run(ctx, 1, Duration::ZERO, rx, |r| tx.send(r).unwrap()).await.unwrap();
    let baseline = received.recv().await.unwrap();
    assert_eq!((baseline.number, baseline.status, baseline.payloads.len()), (0, Some(200), 0));
    let plain = received.recv().await.unwrap().analysis.unwrap();
    assert!(!plain.needs_review && plain.reflection.is_some(), "{plain:?}");
    assert_eq!(plain.extracted, ["alice"]);
    let raw = received.recv().await.unwrap().analysis.unwrap();
    assert!(raw.needs_review);
    assert_eq!(raw.reflection.unwrap().raw, "<>");
    assert!(received.try_recv().is_err(), "基準は 1 件だけ知らせる");
}
