use px_store::{ALL_KINDS, ALL_STATUS, Filter, FlowKind, FlowSource, INLINE_THRESHOLD, NewFlow, Project, StatusClass, Timing};

fn flow(host: &str, body: Vec<u8>) -> NewFlow {
    NewFlow {
        source: FlowSource::Proxy,
        started_at_us: 1,
        duration_us: 2,
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        method: "GET".into(),
        target: "/index".into(),
        status: Some(200),
        req_head: b"GET /index HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
        req_body: Vec::new(),
        res_head: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
        res_body: body,
        error: None,
        orig_request: None,
        orig_response: None,
        req_body_total: None,
        res_body_total: None,
        timing: None,
    }
}

#[test]
fn write_read_export_import() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("a.pxproj");
    let small = b"hello".to_vec();
    let large: Vec<u8> = (0..INLINE_THRESHOLD * 3).map(|i| (i % 251) as u8).collect();

    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    sink.submit(flow("example.com", small.clone()));
    std::fs::write(project.intruder_path(), r#"{"config":{"kind":"Sniper"},"results":[]}"#).unwrap();
    sink.submit(flow("example.org", large.clone()));
    sink.submit(flow("example.org", large.clone())); // 重複排除される
    drop(sink);

    // writer がコミットするまで待つ
    let reader = project.reader().unwrap();
    for _ in 0..100 {
        if reader.count().unwrap() == 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let ids = reader.ids_after(0, &Filter::default()).unwrap();
    assert_eq!(ids.len(), 3);
    let org = reader.ids_after(0, &Filter { text: "ORG".into(), ..Default::default() }).unwrap();
    assert_eq!(org.len(), 2);
    let only = |kinds, status| reader.ids_after(0, &Filter { kinds, status, ..Default::default() }).unwrap().len();
    assert_eq!(only(FlowKind::Other.bit(), ALL_STATUS), 3);
    assert_eq!(only(FlowKind::Image.bit() | FlowKind::Xhr.bit(), ALL_STATUS), 0);
    assert_eq!(only(ALL_KINDS, StatusClass::Ok.bit()), 3);
    assert_eq!(only(ALL_KINDS, StatusClass::NoResponse.bit() | StatusClass::ServerError.bit()), 0);
    assert_eq!(only(ALL_KINDS, 0), 0);
    let scoped = Filter { in_scope_only: true, ..Default::default() };
    assert_eq!(reader.ids_after(0, &scoped).unwrap().len(), 3, "default predicate = everything");
    reader.set_scope(|host, _| host == "example.org").unwrap();
    assert_eq!(reader.ids_after(0, &scoped).unwrap().len(), 2);
    assert_eq!(reader.ids_after(0, &Filter::default()).unwrap().len(), 3, "flag off = no scope filter");
    assert_eq!(reader.detail(ids[0]).unwrap().unwrap().res_body, small);
    assert_eq!(reader.detail(ids[1]).unwrap().unwrap().res_body, large);

    let zip = tmp.path().join("a.zip");
    std::fs::create_dir_all(project.intruder_history_dir()).unwrap();
    std::fs::write(project.intruder_history_dir().join("saved.json"), r#"{"results":[]}"#).unwrap();
    std::fs::write(project.intruder_history_dir().join("partial.tmp"), "incomplete").unwrap();
    project.export_zip(&zip).unwrap();
    drop(reader);
    project.close();

    let imported = Project::import_zip(&zip, tmp.path().join("b.pxproj"), None).unwrap();
    assert_eq!(std::fs::read_to_string(imported.intruder_history_dir().join("saved.json")).unwrap(), r#"{"results":[]}"#);
    assert!(!imported.intruder_history_dir().join("partial.tmp").exists());
    assert_eq!(std::fs::read_to_string(imported.intruder_path()).unwrap(), r#"{"config":{"kind":"Sniper"},"results":[]}"#);
    let r = imported.reader().unwrap();
    assert_eq!(r.count().unwrap(), 3);
    assert_eq!(r.detail(ids[2]).unwrap().unwrap().res_body, large);
}

#[test]
fn edited_flow_keeps_original() {
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("e.pxproj"), None).unwrap();
    let mut f = flow("example.com", b"edited-res".to_vec());
    f.orig_request = Some((b"GET /orig HTTP/1.1\r\n\r\n".to_vec(), b"orig-req-body".to_vec()));
    f.orig_response = Some((b"HTTP/1.1 500 X\r\n\r\n".to_vec(), Vec::new()));
    project.sink().submit(f);
    let reader = project.reader().unwrap();
    for _ in 0..100 {
        if reader.count().unwrap() == 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let d = reader.detail(1).unwrap().unwrap();
    assert_eq!(d.summary.edited, px_store::EDITED_REQUEST | px_store::EDITED_RESPONSE);
    assert_eq!(d.orig_request.unwrap().1, b"orig-req-body");
    assert_eq!(d.orig_response.unwrap(), (b"HTTP/1.1 500 X\r\n\r\n".to_vec(), Vec::new()));
}

#[test]
fn export_and_extract_report_progress_and_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let large: Vec<u8> = (0..INLINE_THRESHOLD * 2).map(|i| (i % 7) as u8).collect();
    project.sink().submit(flow("example.com", large));
    project.close();

    // 中止すると書きかけの zip は残らない
    let zip = tmp.path().join("p.zip");
    let err = Project::export_dir(&dir, &zip, &mut |done, _| done == 0).unwrap_err();
    assert!(matches!(err, px_store::StoreError::Cancelled), "{err}");
    assert!(!zip.exists());

    let mut last = (0, 0);
    Project::export_dir(&dir, &zip, &mut |d, t| {
        last = (d, t);
        true
    })
    .unwrap();
    assert!(last.1 > 0 && last.0 == last.1, "{last:?}");

    // 展開を中止すると作ったフォルダは消える
    let dest = tmp.path().join("q.pxproj");
    let err = Project::extract_zip(&zip, &dest, &mut |done, _| done < 2).unwrap_err();
    assert!(matches!(err, px_store::StoreError::Cancelled), "{err}");
    assert!(!dest.exists());

    Project::extract_zip(&zip, &dest, &mut |_, _| true).unwrap();
    let opened = Project::open(&dest, None).unwrap();
    assert_eq!(opened.reader().unwrap().count().unwrap(), 1);
}

#[test]
fn notes_are_saved_cleared_and_kept_after_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("n.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    sink.submit(flow("a.test", Vec::new()));
    sink.submit(flow("b.test", Vec::new()));
    // 記録の直後に積んでも、記録と同じ順に書かれる
    sink.set_note(1, "ログイン後のトークン");
    sink.set_note(2, "消す予定");
    sink.set_note(2, "   "); // 空白だけなら削除
    drop(sink);
    project.close();

    let project = Project::open(&dir, None).unwrap();
    let reader = project.reader().unwrap();
    assert_eq!(reader.summary(1).unwrap().unwrap().note.as_deref(), Some("ログイン後のトークン"));
    assert_eq!(reader.summary(2).unwrap().unwrap().note, None);
}

fn wait_for(reader: &px_store::Reader, n: i64) {
    for _ in 0..200 {
        if reader.count().unwrap() >= n && reader.passive_progress().unwrap().0 >= n {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("記録が {n} 件になりません");
}

#[test]
fn ids_websocket_and_truncation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("w.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    assert_eq!(sink.submit(flow("a.test", Vec::new())), 1, "submit が記録される ID を返す");
    let mut big = flow("a.test", b"head".to_vec());
    big.res_body_total = Some(10_000);
    let ws_flow = sink.submit(big);
    assert_eq!(ws_flow, 2);
    for (i, text) in ["hello", "world"].iter().enumerate() {
        sink.submit_ws(px_store::WsMessage {
            id: 0,
            flow_id: ws_flow,
            at_us: i as i64,
            from_client: i == 0,
            opcode: px_store::WsMessage::TEXT,
            len: text.len() as u64,
            data: text.as_bytes().to_vec(),
        });
    }
    drop(sink);
    project.close();

    // 開き直しても ID は続きから振る
    let project = Project::open(&dir, None).unwrap();
    assert_eq!(project.sink().submit(flow("b.test", Vec::new())), 3);
    let reader = project.reader().unwrap();
    wait_for(&reader, 3);
    let s = reader.summary(2).unwrap().unwrap();
    assert_eq!((s.res_body_len, s.truncated), (10_000, px_store::TRUNCATED_RESPONSE));
    let msgs = reader.ws_messages(ws_flow, 0).unwrap();
    assert_eq!(msgs.iter().map(|m| (m.from_client, m.data.as_slice())).collect::<Vec<_>>(), [(true, &b"hello"[..]), (false, b"world")]);
    assert_eq!(reader.ws_messages(ws_flow, msgs[0].id).unwrap().len(), 1, "差分だけ取れる");
}

#[test]
fn site_filter_matches_path_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("s.pxproj"), None).unwrap();
    let sink = project.sink();
    for target in ["/a", "/a/b?x=1", "/a?q", "/ab", "/", "/a/"] {
        let mut f = flow("example.com", Vec::new());
        f.target = target.into();
        sink.submit(f);
    }
    let mut other = flow("example.com", Vec::new());
    other.port = 8443;
    sink.submit(other);
    let reader = project.reader().unwrap();
    wait_for(&reader, 7);
    let site = |path: &str| {
        let f = Filter {
            site: Some(px_store::SiteFilter { scheme: "https".into(), host: "example.com".into(), port: 443, path: path.into() }),
            ..Default::default()
        };
        reader.ids_after(0, &f).unwrap()
    };
    assert_eq!(site(""), [1, 2, 3, 4, 5, 6], "ホスト全体（別ポートは含めない）");
    assert_eq!(site("/a"), [1, 2, 3, 6], "/ab は含めない");
    assert_eq!(site("/a/b"), [2]);
    assert_eq!(reader.site_rows_after(5, false).unwrap().len(), 2);
}

#[test]
fn advanced_filters_and_content_search() {
    use px_store::{ALL_METHODS, ContentQuery, MethodClass, SearchIn};
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("f.pxproj"), None).unwrap();
    let sink = project.sink();
    // 1: GET、gzip の Body に「秘密のトークン」
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all("{\"msg\":\"秘密のトークン\"}".as_bytes()).unwrap();
    let mut f = flow("api.example.com", gz.finish().unwrap());
    f.res_head = Some(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec());
    f.target = "/v1/users".into();
    sink.submit(f);
    // 2: POST、Request の Body に password、大きい Response（ファイルに置かれる）、遅い
    let mut f = flow("www.example.com", vec![b'x'; INLINE_THRESHOLD * 2]);
    f.method = "POST".into();
    f.req_body = b"user=a&password=Hunter2".to_vec();
    f.duration_us = 1_500_000;
    sink.submit(f);
    // 3: CONNECT（その他のメソッド）
    let mut f = flow("www.example.com", Vec::new());
    f.method = "CONNECT".into();
    sink.submit(f);
    sink.set_note(3, "メモ");
    drop(sink);
    let reader = project.reader().unwrap();
    wait_for(&reader, 3);

    let ids = |f: Filter| reader.ids_after(0, &f).unwrap();
    let methods = |m: &[MethodClass]| m.iter().fold(0, |acc, m| acc | m.bit());
    assert_eq!(ids(Filter { methods: methods(&[MethodClass::Post]), ..Default::default() }), [2]);
    assert_eq!(ids(Filter { methods: methods(&[MethodClass::Get, MethodClass::Other]), ..Default::default() }), [1, 3]);
    assert_eq!(ids(Filter { methods: ALL_METHODS & !MethodClass::Other.bit(), ..Default::default() }), [1, 2]);
    assert_eq!(ids(Filter { noted_only: true, ..Default::default() }), [3]);
    assert_eq!(ids(Filter { length: (Some(1), Some(100)), ..Default::default() }), [1]);
    assert_eq!(ids(Filter { length: (Some(INLINE_THRESHOLD as u64), None), ..Default::default() }), [2]);
    assert_eq!(ids(Filter { duration_ms: (Some(1000), None), ..Default::default() }), [2]);
    assert_eq!(ids(Filter { duration_ms: (None, Some(0)), ..Default::default() }), [1, 3], "2 µs は 0 ms");
    assert_eq!(ids(Filter { text: r"^/v\d+/".into(), text_regex: true, ..Default::default() }), [1]);
    assert_eq!(ids(Filter { text: r"^API\.".into(), text_regex: true, ..Default::default() }), [1], "大文字小文字無視");

    let content = |text: &str, regex: bool, case_sensitive: bool, target: SearchIn| Filter {
        content: ContentQuery { text: text.into(), regex, case_sensitive, target },
        ..Default::default()
    };
    assert_eq!(ids(content("秘密のトークン", false, false, SearchIn::Both)), [1], "gzip を展開して探す");
    assert_eq!(ids(content("HUNTER2", false, false, SearchIn::Both)), [2]);
    assert!(ids(content("HUNTER2", false, true, SearchIn::Both)).is_empty(), "大文字小文字を区別");
    assert!(ids(content("Hunter2", false, false, SearchIn::Response)).is_empty(), "Response だけ");
    assert_eq!(ids(content("x{1000}", true, false, SearchIn::Response)), [2], "ファイルに置いた Body も");
    assert_eq!(ids(content("content-encoding: gzip", false, false, SearchIn::Response)), [1], "ヘッダも");
    assert_eq!(ids(content("a.b", false, false, SearchIn::Both)), Vec::<i64>::new(), "正規表現でなければ . はそのまま");

    let bad = content("(", true, false, SearchIn::Both);
    assert!(bad.error().is_some());
    assert!(reader.ids_after(0, &bad).is_err());

    // 期限を過ぎていても 1 件は進み、続きから調べられる
    let all = content("e", false, false, SearchIn::Both);
    let past = Some(std::time::Instant::now());
    let first = reader.scan_after(0, &all, past).unwrap();
    assert_eq!((first.upto, first.complete), (1, false));
    let rest = reader.scan_after(first.upto, &all, None).unwrap();
    assert_eq!((rest.upto, rest.complete), (3, true));
}

#[test]
fn colors_and_delete() {
    use px_store::{ALL_COLORS, RowColor, NO_COLOR};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("d.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    let large: Vec<u8> = (0..INLINE_THRESHOLD * 2).map(|i| (i % 13) as u8).collect();
    let shared: Vec<u8> = (0..INLINE_THRESHOLD * 2).map(|i| (i % 17) as u8).collect();
    sink.submit(flow("a.test", large)); // 1: このフローだけが参照する大きい Body
    sink.submit(flow("a.test", shared.clone())); // 2, 3: 同じ Body を共有
    sink.submit(flow("a.test", shared.clone()));
    let mut ws = flow("a.test", Vec::new());
    ws.status = Some(101);
    let ws_id = sink.submit(ws);
    sink.submit_ws(px_store::WsMessage {
        id: 0,
        flow_id: ws_id,
        at_us: 0,
        from_client: true,
        opcode: px_store::WsMessage::TEXT,
        len: 2,
        data: b"hi".to_vec(),
    });
    sink.set_color(vec![1, 2], Some(RowColor::Red));
    sink.set_color(vec![2], Some(RowColor::Blue));
    sink.set_color(vec![4], Some(RowColor::Green));
    sink.set_color(vec![4], None);
    let reader = project.reader().unwrap();
    wait_for(&reader, 4);
    let files = |dir: &std::path::Path| {
        let mut n = 0;
        let mut stack = vec![dir.join("bodies")];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                } else {
                    n += 1;
                }
            }
        }
        n
    };
    for _ in 0..100 {
        if reader.summary(4).unwrap().unwrap().color.is_none() && reader.summary(2).unwrap().unwrap().color.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(reader.summary(1).unwrap().unwrap().color, Some(RowColor::Red));
    assert_eq!(reader.summary(2).unwrap().unwrap().color, Some(RowColor::Blue));
    assert_eq!(reader.summary(4).unwrap().unwrap().color, None);
    let colored = |colors| reader.ids_after(0, &Filter { colors, ..Default::default() }).unwrap();
    assert_eq!(colored(RowColor::Red.bit() | RowColor::Blue.bit()), [1, 2]);
    assert_eq!(colored(NO_COLOR), [3, 4]);
    assert!(colored(0).is_empty());
    assert_eq!(colored(ALL_COLORS).len(), 4);
    assert_eq!(files(&dir), 2);

    // 1 と 2 と 4 を消す。共有している Body は 3 が使うので残る
    sink.delete(vec![1, 2, 4]);
    drop(sink);
    project.close();
    let project = Project::open(&dir, None).unwrap();
    let reader = project.reader().unwrap();
    assert_eq!(reader.ids_after(0, &Filter::default()).unwrap(), [3]);
    assert!(reader.ws_messages(ws_id, 0).unwrap().is_empty(), "WebSocket のメッセージも消える");
    assert_eq!(files(&dir), 1, "参照されなくなった Body のファイルだけ消える");
    assert_eq!(reader.detail(3).unwrap().unwrap().res_body, shared);
}

#[test]
fn out_of_scope_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("o.pxproj"), None).unwrap();
    let sink = project.sink();
    for host in ["a.test", "b.test", "a.test"] {
        sink.submit(flow(host, Vec::new()));
    }
    let reader = project.reader().unwrap();
    wait_for(&reader, 3);
    assert!(reader.ids_out_of_scope().unwrap().is_empty(), "既定はすべて診断対象");
    reader.set_scope(|host, _| host == "a.test").unwrap();
    assert_eq!(reader.ids_out_of_scope().unwrap(), [2]);
}

#[test]
fn passive_findings_are_recorded_and_rescanned() {
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("p.pxproj"), None).unwrap();
    let sink = project.sink();
    let mut f = flow("example.com", b"<html>Traceback (most recent call last):</html>".to_vec());
    f.res_head = Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: SID=1; Secure; HttpOnly\r\n\r\n".to_vec());
    sink.submit(f);
    sink.submit(flow("example.org", Vec::new()));
    let reader = project.reader().unwrap();
    wait_for(&reader, 2);
    let found = reader.findings_of(1).unwrap();
    let ids: Vec<&str> = found.iter().map(|f| f.check.as_str()).collect();
    assert!(ids.contains(&"error-message") && ids.contains(&"cookie-no-samesite"), "{ids:?}");
    assert_eq!(found[0].severity, px_store::Severity::Low, "重い順");
    assert_eq!(reader.summary(1).unwrap().unwrap().max_severity, Some(px_store::Severity::Low));
    assert_eq!(reader.summary(2).unwrap().unwrap().max_severity, None);
    let groups = reader.finding_groups(false).unwrap();
    assert!(groups.iter().all(|g| g.host == "example.com" && g.flows == 1));
    assert_eq!(reader.findings_in("error-message", "example.com").unwrap().len(), 1);

    let before = groups.len();
    sink.rescan_passive();
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(20));
        if reader.passive_progress().unwrap() == (2, 2) && reader.finding_groups(false).unwrap().len() == before {
            return;
        }
    }
    panic!("再スキャンが終わりません: {:?}", reader.passive_progress().unwrap());
}

#[test]
fn overview_har_keeps_relative_times_and_excludes_free_text() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("overview.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    let mut ids = Vec::new();
    for (i, path) in ["/private?a=1", "/private?a=2", "/private2"].iter().enumerate() {
        let mut f = flow("private.test", b"private-response".to_vec());
        f.started_at_us = 1_700_000_000_000_000 + i as i64 * 1_000_000;
        f.target = path.to_string();
        f.method = "private-method".into();
        f.req_head = b"private-method / private-version\r\nAuthorization: private-token\r\n\r\n".to_vec();
        f.req_body = b"private-request".to_vec();
        f.error = Some("private-error".into());
        f.res_head = Some(b"HTTP/1.1 200 private-reason\r\nSet-Cookie: private-cookie\r\nLocation: /private\r\n\r\n".to_vec());
        ids.push(sink.submit(f));
    }
    drop(sink);
    project.close();
    let out = tmp.path().join("overview.har");
    assert_eq!(Project::export_overview_har(&dir, &ids, &out, &mut |_, _| true).unwrap(), 3);
    let raw = std::fs::read_to_string(out).unwrap();
    assert!(!raw.contains("private"));
    let har: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let entries = &har["log"]["entries"];
    assert_eq!(entries[0]["request"]["url"], entries[1]["request"]["url"]);
    assert_ne!(entries[0]["request"]["url"], entries[2]["request"]["url"]);
    assert_eq!(entries[0]["request"]["method"], "OTHER");
    assert_eq!(entries[1]["startedDateTime"], "2000-01-01T00:00:01Z");
}

#[test]
fn har_round_trip_keeps_messages_timing_and_notes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("h.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    let mut gz = flow("api.example.com", Vec::new());
    gz.method = "POST".into();
    gz.target = "/v1/x?q=1".into();
    gz.req_head = b"POST /v1/x?q=1 HTTP/1.1\r\nHost: api.example.com\r\nCookie: s=1\r\n\r\n".to_vec();
    gz.req_body = b"a=1".to_vec();
    {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(br#"{"ok":true}"#).unwrap();
        gz.res_body = enc.finish().unwrap();
    }
    gz.res_head = Some(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n".to_vec());
    gz.status = Some(201);
    gz.started_at_us = 1_792_544_523_456_000;
    gz.duration_us = 9_000;
    gz.timing = Some(Timing { blocked_us: 1000, dns_us: Some(2000), connect_us: Some(1000), tls_us: Some(1000), send_us: 0, wait_us: 3000, receive_us: 1000 });
    let id = sink.submit(gz);
    sink.set_note(id, "メモ");
    let mut tunnel = flow("pinned.example.com", Vec::new());
    tunnel.source = FlowSource::Tunnel;
    sink.submit(tunnel);
    let mut binary = flow("cdn.example.com", vec![0, 159, 146, 150]);
    binary.res_head = Some(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".to_vec());
    binary.started_at_us = 1_792_544_524_000_000;
    sink.submit(binary);
    drop(sink);
    let reader = project.reader().unwrap();
    wait_for(&reader, 3);
    let d = reader.detail(id).unwrap().unwrap();
    assert_eq!(d.timing, Some(Timing { blocked_us: 1000, dns_us: Some(2000), connect_us: Some(1000), tls_us: Some(1000), send_us: 0, wait_us: 3000, receive_us: 1000 }));
    let ids = reader.ids_after(0, &Filter::default()).unwrap();
    project.close();

    let har = tmp.path().join("h.har");
    assert_eq!(Project::export_har(&dir, &ids, &har, &mut |_, _| true).unwrap(), 2, "TLS パススルーは書かない");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&har).unwrap()).unwrap();
    let e = &v["log"]["entries"][0];
    assert_eq!(e["request"]["url"], "https://api.example.com/v1/x?q=1");
    assert_eq!(e["response"]["content"]["text"], r#"{"ok":true}"#, "展開して書く");
    assert_eq!(e["comment"], "メモ");
    assert_eq!(e["timings"]["connect"], 2.0, "connect は ssl を含む");
    assert_eq!(v["log"]["entries"][1]["response"]["content"]["encoding"], "base64");

    // 別の案件に取り込む
    let mut imported = v.clone();
    imported["log"]["entries"][0]["request"]["httpVersion"] = serde_json::json!("h2");
    imported["log"]["entries"][0]["response"]["httpVersion"] = serde_json::json!("http/2.0");
    std::fs::write(&har, imported.to_string()).unwrap();
    let other_dir = tmp.path().join("i.pxproj");
    let other = Project::create(&other_dir, None).unwrap();
    assert_eq!(Project::import_har(&har, &other.sink(), &mut |_, _| true).unwrap(), 2);
    let reader = other.reader().unwrap();
    wait_for(&reader, 2);
    let ids = reader.ids_after(0, &Filter::default()).unwrap();
    let a = reader.detail(ids[0]).unwrap().unwrap();
    assert_eq!(a.summary.source, FlowSource::Import);
    assert_eq!(reader.har_http2(ids[0]).unwrap(), [true,true]);
    assert_eq!(reader.har_http2(ids[1]).unwrap(), [false,false]);
    let overview = tmp.path().join("overview.har");
    assert_eq!(Project::export_overview_har(&other_dir, &ids, &overview, &mut |_, _| true).unwrap(), 2);
    let raw = std::fs::read_to_string(&overview).unwrap();
    for private in ["example.com", "/v1/x", "q=1", "s=1", "a=1", "メモ", "image/png", "Created", "2026-"] {
        assert!(!raw.contains(private), "概要 HAR に {private} が残っています");
    }
    let summary: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let first = &summary["log"]["entries"][0];
    assert_eq!(first["request"]["url"], "https://host-1.invalid/path-1");
    assert_eq!(first["request"]["method"], "POST");
    assert_eq!(first["request"]["httpVersion"], "HTTP/2");
    assert_eq!(first["response"]["httpVersion"], "HTTP/2");
    assert_eq!(first["response"]["status"], 201);
    assert_eq!(first["timings"], e["timings"]);
    assert_eq!(first["request"]["bodySize"], 3);
    for item in summary["log"]["entries"].as_array().unwrap() {
        for side in ["request", "response"] {
            assert_eq!(item[side]["headers"], serde_json::json!([]));
            assert_eq!(item[side]["cookies"], serde_json::json!([]));
        }
        assert!(item["request"].get("postData").is_none());
        assert!(item["response"]["content"].get("text").is_none());
    }
    Project::export_har(&other_dir, &ids, &har, &mut |_, _| true).unwrap();
    let roundtrip: serde_json::Value = serde_json::from_slice(&std::fs::read(&har).unwrap()).unwrap();
    assert_eq!(roundtrip["log"]["entries"][0]["response"]["httpVersion"], "HTTP/2");
    assert_eq!((a.summary.method.as_str(), a.summary.target.as_str(), a.summary.status), ("POST", "/v1/x?q=1", Some(201)));
    assert_eq!(a.summary.started_at_us, 1_792_544_523_456_000);
    assert_eq!(a.summary.note.as_deref(), Some("メモ"));
    assert_eq!(a.req_body, b"a=1");
    assert_eq!(a.res_body, br#"{"ok":true}"#);
    assert!(!String::from_utf8_lossy(a.res_head.as_deref().unwrap()).contains("Content-Encoding"), "展開済みなので外す");
    assert_eq!(a.timing, d.timing);
    let b = reader.detail(ids[1]).unwrap().unwrap();
    assert_eq!(b.res_body, [0, 159, 146, 150]);
}

#[test]
fn repeater_file_is_exported() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("r.pxproj");
    let project = Project::create(&dir, None).unwrap();
    std::fs::write(project.repeater_path(), "{\"tabs\":[]}").unwrap();
    project.close();
    let zip = tmp.path().join("r.zip");
    Project::export_dir(&dir, &zip, &mut |_, _| true).unwrap();
    let dest = tmp.path().join("s.pxproj");
    Project::extract_zip(&zip, &dest, &mut |_, _| true).unwrap();
    assert_eq!(std::fs::read_to_string(dest.join("repeater.json")).unwrap(), "{\"tabs\":[]}");
}

#[test]
fn sparse_scans_and_incremental_findings() {
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("delta.pxproj"), None).unwrap();
    let reader = project.reader().unwrap();
    let sink = project.sink();
    for target in ["/a", "/b", "/new"] {
        let mut f = flow("demo.test", vec![]);
        f.target = target.into();
        f.res_head = Some(b"HTTP/1.1 200 OK\r\nSet-Cookie: A=1\r\nSet-Cookie: B=2\r\n\r\n".to_vec());
        sink.submit(f);
    }
    wait_for(&reader, 3);
    let mut filter = Filter { text: "/a".into(), ..Default::default() };
    let first = reader.scan_after(0, &filter, None).unwrap();
    assert_eq!(first.ids, [1]);
    assert_eq!(first.upto, 3);
    filter.text = "missing".into();
    filter.content.text = "example".into();
    let empty = reader.scan_after(0, &filter, None).unwrap();
    assert!(empty.ids.is_empty() && empty.complete);
    assert_eq!(empty.upto, 3);
    sink.submit(flow("missing.test", b"example".to_vec()));
    wait_for(&reader, 4);
    assert_eq!(reader.scan_after(empty.upto, &filter, None).unwrap().ids, [4]);

    let upto = reader.passive_upto().unwrap();
    let left = reader.finding_groups_between(false, 0, 1).unwrap();
    let right = reader.finding_groups_between(false, 1, upto).unwrap();
    assert!(!left.is_empty());
    for group in reader.finding_groups(false).unwrap() {
        let count: i64 =
            left.iter().chain(&right).filter(|g| g.check == group.check && g.host == group.host).map(|g| g.flows).sum();
        assert_eq!(group.flows, count);
    }
    reader.set_scope(|_, path| path == "/b").unwrap();
    let scoped = reader.finding_groups_between(true, 0, upto).unwrap();
    assert!(!scoped.is_empty());
    for group in scoped {
        assert_eq!(group.flows, 1);
        let hits = reader.findings_between(&group.check, &group.host, true, 0, upto).unwrap();
        assert!(!hits.is_empty() && hits.iter().all(|h| h.flow_id == 2));
    }
}

#[test]
#[ignore = "manual performance measurement"]
fn history_benchmark() {
    use std::time::Instant;
    let tmp = tempfile::tempdir().unwrap();
    let project = Project::create(tmp.path().join("bench.pxproj"), None).unwrap();
    let sink = project.sink();
    let start = Instant::now();
    for i in 0..100_100 {
        let mut f = flow("demo.test", vec![]);
        f.target = format!("/items/{i}");
        f.res_head = Some(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n".to_vec());
        sink.submit(f);
    }
    drop(sink);
    project.close();
    eprintln!("write + scan: {:?}", start.elapsed());
    let project = Project::open(tmp.path().join("bench.pxproj"), None).unwrap();
    let reader = project.reader().unwrap();
    assert_eq!(reader.count().unwrap(), 100_100);
    let filter = Filter { text: "absent".into(), ..Default::default() };
    for after in [0, 100_000] {
        let mut samples = Vec::new();
        for _ in 0..11 {
            let now = Instant::now();
            let scan = reader.scan_after(after, &filter, None).unwrap();
            samples.push(now.elapsed());
            assert!(scan.ids.is_empty());
            assert_eq!(scan.upto, 100_100);
        }
        samples.sort();
        let now = Instant::now();
        let groups = reader.finding_groups_between(false, after, 100_100).unwrap();
        assert!(!groups.is_empty());
        eprintln!("after={after} search median={:?} grouping={:?}", samples[5], now.elapsed());
    }
}

#[test]
fn recorded_response_prefers_latest_success() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("r.pxproj");
    let project = Project::create(&dir, None).unwrap();
    let sink = project.sink();
    let with = |target: &str, status: u16, body: &[u8]| NewFlow {
        target: target.into(),
        status: Some(status),
        res_head: Some(format!("HTTP/1.1 {status} X\r\n\r\n").into_bytes()),
        ..flow("a.test", body.to_vec())
    };
    sink.submit(with("/s.css", 200, b"old"));
    sink.submit(with("/s.css", 200, b"new"));
    sink.submit(with("/s.css", 500, b"err"));
    sink.submit(with("/s.css", 304, b""));
    sink.submit(NewFlow { method: "POST".into(), ..with("/p", 200, b"post") });
    sink.submit(with("http://a.test/abs", 404, b"nf"));
    drop(sink);
    let reader = project.reader().unwrap();
    wait_for(&reader, 6);

    // 別プロセスから読むときと同じく、案件を開かずに読む
    let ro = Project::open_reader(&dir).unwrap();
    let body = |targets: &[&str]| ro.recorded_response("https", "a.test", 443, targets).unwrap().map(|(_, b)| b);
    assert_eq!(body(&["/s.css"]).as_deref(), Some(&b"new"[..]));
    assert_eq!(body(&["/x", "http://a.test/abs"]).as_deref(), Some(&b"nf"[..]));
    assert_eq!(body(&["/p"]), None);
    assert!(ro.recorded_response("https", "a.test", 8443, &["/s.css"]).unwrap().is_none());
    assert!(Project::open_reader(tmp.path()).is_err());
}
