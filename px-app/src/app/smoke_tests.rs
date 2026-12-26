//! 実際のアプリをウィンドウなしで動かし、記録済みの案件で各タブを描画できることを確かめる。

use egui::Modifiers;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use px_proxy::access_check::Verdict;
use px_proxy::active_check::Finding as ActiveFinding;
use px_store::{Filter, FlowSource, RowColor, NewFlow, Project, SiteFilter, WsMessage};

use super::intercept_tab::Editor;
use super::site_map_tab::SiteView;
use super::{PxApp, Tab};

pub(super) fn flow(host: &str, target: &str, status: u16, res_head: &str, res_body: &[u8]) -> NewFlow {
    NewFlow {
        source: FlowSource::Proxy,
        started_at_us: 1_791_455_696_789_000,
        duration_us: 12_000,
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        method: "GET".into(),
        target: target.into(),
        status: Some(status),
        req_head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        req_body: Vec::new(),
        res_head: Some(res_head.as_bytes().to_vec()),
        res_body: res_body.to_vec(),
        error: None,
        orig_request: None,
        orig_response: None,
        req_body_total: None,
        res_body_total: None,
        timing: None,
    }
}

/// HTML・JSON・WebSocket・TLS パススルー・切り詰めた Body の 5 件を記録した案件を作る。
pub(super) fn recorded_project(dir: &std::path::Path) {
    let project = Project::create(dir, None).unwrap();
    let sink = project.sink();
    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.1\r\n\r\n";
    sink.submit(flow("example.com", "/a/b", 200, html, b"<html><body><p>one</p></body></html>"));
    let json = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let mut api = flow("example.com", "/a/c?x=1", 200, json, br#"{"user":"alice","role":"admin"}"#);
    api.timing = Some(px_store::Timing { blocked_us: 500, dns_us: Some(1500), connect_us: Some(2000), tls_us: Some(3000), send_us: 0, wait_us: 4000, receive_us: 1000 });
    sink.submit(api);
    let ws = sink.submit(flow("chat.example.com", "/ws", 101, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", b""));
    for (i, text) in [r#"{"hello":1}"#, "pong"].iter().enumerate() {
        sink.submit_ws(WsMessage {
            id: 0,
            flow_id: ws,
            at_us: 1_791_455_697_000_000 + i as i64,
            from_client: i == 0,
            opcode: WsMessage::TEXT,
            len: text.len() as u64,
            data: text.as_bytes().to_vec(),
        });
    }
    let mut tunnel = flow("pinned.example.com", "pinned.example.com:443", 200, "HTTP/1.1 200 Connection Established\r\n\r\n", b"");
    tunnel.source = FlowSource::Tunnel;
    tunnel.method = "CONNECT".into();
    sink.submit(tunnel);
    let mut big = flow("files.example.com", "/big.bin", 200, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n", &[0u8; 1024]);
    big.res_body_total = Some(50 * 1024 * 1024);
    sink.submit(big);
    drop(sink);
    project.close();
}

fn has_label(h: &Harness<'_, PxApp>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn drag(h: &mut Harness<'_, PxApp>, from: egui::Pos2, to: egui::Pos2) {
    let button = |pos, pressed| egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
    for e in [egui::Event::PointerMoved(from), button(from, true), egui::Event::PointerMoved(to), button(to, false)] {
        h.input_mut().events.push(e);
        h.run_steps(1);
    }
    h.run_steps(2);
}

/// 記録の書き込み（別スレッド）を待ちながら描画を進める。
fn wait_until(h: &mut Harness<'_, PxApp>, done: impl Fn(&PxApp) -> bool) {
    for _ in 0..200 {
        h.run_steps(1);
        if done(h.state()) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("条件が満たされません");
}

#[test]
fn every_tab_renders_recorded_traffic() {
    let tmp = tempfile::tempdir().unwrap();
    // CA と「最近の案件」を利用者の設定フォルダに書かないよう、一時フォルダへ向ける。
    // SAFETY: px-app のテストで APPDATA を読むのはこのテストだけ
    unsafe { std::env::set_var("APPDATA", tmp.path().join("appdata")) };
    let dir = tmp.path().join("smoke.pxproj");
    recorded_project(&dir);

    let opts = crate::launch_options::LaunchOptions { project: Some(dir), ..Default::default() };
    let mut h = Harness::builder()
        .with_size([1400.0, 900.0])
        .build_eframe(|cc| PxApp::new(cc.egui_ctx.clone(), opts).expect("アプリを起動できる"));
    h.run_steps(3);
    wait_until(&mut h, |a| !a.history.scanning);
    assert_eq!(h.state().history.ids.len(), 5, "ログに記録が並ぶ");
    for label in ["ログ", "インターセプト", "再送信", "連続送信", "データ比較"] {
        assert!(has_label(&h, label), "{label}");
    }
    assert!(has_label(&h, "待受停止中"));
    for label in ["停止中も利用可", "停止中も送信可", "待受連動"] {
        assert!(!has_label(&h, label), "{label}");
    }
    for width in [800., 1280., 1400.] {
        h.set_size(egui::vec2(width, 900.));
        h.run_steps(3);
        let controls = h.get_by_label("▶ プロキシ開始").rect();
        let mut previous: Option<egui::Rect> = None;
        for name in ["ログ", "インターセプト", "再送信", "連続送信",
            "検出", "権限チェック", "能動チェック", "集計", "データ比較",
            "診断対象 / ルール", "ダミーサーバ"] {
            let tab = h.get_by_label(name).rect();
            if let Some(prev) = previous {
                assert!(tab.top() >= prev.bottom() || tab.left() >= prev.right(), "{name} {tab:?} at {width}");
            }
            previous = Some(tab);
            assert!(tab.top() > controls.bottom() && tab.right() <= width, "{name} {tab:?} at {width}");
        }
    }
    h.get_by_label("インターセプト").click();
    h.run_steps(3);
    assert!(has_label(&h, "新しい接続は受け付けません"));
    h.state_mut().listen_addr = "127.0.0.1:0".into();
    h.get_by_label("▶ プロキシ開始").click();
    h.run_steps(3);
    assert!(has_label(&h, "● 待受中"));
    h.get_by_label("ブラウザ起動").click();
    h.run_steps(3);
    assert!(has_label(&h, "Chrome") && has_label(&h, "Edge（一時）"));
    h.get_by_label("プロファイル管理・ブラウザ設定…").click();
    h.run_steps(3);
    assert!(has_label(&h, "設定を保存") && has_label(&h, "開始 URL"));
    h.get_by_label("設定を閉じる").click();
    h.run_steps(3);
    assert!(!has_label(&h, "新しい接続は受け付けません"));
    h.get_by_label("■ プロキシ停止").click();
    h.run_steps(3);
    assert!(has_label(&h, "待受停止中"));
    h.get_by_label("再送信").click();
    h.run_steps(3);
    assert!(has_label(&h, "待受停止中でも送信は可能"));
    h.get_by_label("ログ").click();
    h.run_steps(3);
    assert!(has_label(&h, "10-08"), "時刻の列");
    assert!(has_label(&h, "TLS パススルー") && has_label(&h, "一部のみ記録"), "備考");

    // 各行の詳細
    for id in 1..=5 {
        h.state_mut().select_flow(id);
        h.run_steps(2);
    }
    assert!(has_label(&h, "Response の Body は先頭"), "切り詰めの注記");
    h.state_mut().select_flow(1);
    h.run_steps(2);
    assert!(has_label(&h, "検出"), "パッシブチェックの検出");
    // Request / Response の間のつまみをドラッグすると幅が変わる
    let res = |h: &Harness<'_, PxApp>| h.get_by_label("Response").rect();
    let before = res(&h);
    let at = egui::pos2(before.left() - 4.0, before.bottom() + 40.0);
    drag(&mut h, at, at + egui::vec2(150.0, 0.0));
    let moved = res(&h).left() - before.left();
    assert!((140.0..=160.0).contains(&moved), "Response が {moved} だけ右へ動く");
    h.state_mut().select_flow(3);
    h.run_steps(2);
    assert!(has_label(&h, "WebSocket (2)"), "WebSocket のメッセージ");
    assert!(has_label(&h, "メッセージ 2 / 2 件"));

    // サイトマップ: 「ログ」の中の表示。絞り込み条件の下にあり、ツリーも条件に一致する通信から作る
    h.get_by_label("サイトマップ").click();
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::SiteMap);
    assert!(has_label(&h, "https://example.com  (2)"));
    let tree_top = h.get_by_label("https://example.com  (2)").rect().top();
    let filter_bottom = h.get_by_label("静的ファイルを隠す").rect().bottom();
    assert!(filter_bottom < tree_top, "絞り込みはツリーと一覧の上にある: {filter_bottom} < {tree_top}");
    h.state_mut().history.filter.text = "files.example".into();
    h.run_steps(3);
    wait_until(&mut h, |a| !a.history.scanning);
    h.run_steps(3);
    assert!(!has_label(&h, "https://example.com  (2)"), "条件に一致しないホストはツリーから消える");
    assert!(has_label(&h, "https://files.example.com  (1)"));
    h.state_mut().history.filter.text.clear();
    h.run_steps(3);
    wait_until(&mut h, |a| !a.history.scanning);
    h.run_steps(3);
    assert!(has_label(&h, "https://example.com  (2)"));
    h.get_by_label("すべて閉じる").click();
    h.run_steps(3);
    assert!(!has_label(&h, "a/  (2)") && !has_label(&h, "a  (2)"), "ホストを閉じると配下は見えない");
    h.get_by_label("すべて開く").click();
    h.run_steps(3);
    assert!(has_label(&h, "https://example.com  (2)"));
    // ノードを選ぶと、一覧だけがその配下になる（条件の結果は変わらない）
    h.state_mut().site_map.selected =
        Some(SiteFilter { scheme: "https".into(), host: "example.com".into(), port: 443, path: "/a".into() });
    h.run_steps(3);
    assert_eq!(h.state().history.rows(), [1, 2]);
    assert_eq!(h.state().history.ids.len(), 5);
    assert!(has_label(&h, "ツリーで選んだ example.com/a") && has_label(&h, "一覧の 2 件を"));
    // 「画面」に切り替えると HTML の画面のツリーになり、パスのノードの絞り込みは外れる
    h.get_by_label("画面").click();
    h.run_steps(3);
    assert_eq!(h.state().site_map.view, SiteView::Screen);
    assert!(has_label(&h, "GET /a/b"), "HTML の画面");
    assert_eq!(h.state().history.rows().len(), 5);
    h.get_by_label("パス").click();
    h.run_steps(3);
    assert_eq!(h.state().history.rows(), [1, 2]);
    // 一覧に戻るとノードの絞り込みは外れる
    h.get_by_label("一覧").click();
    h.run_steps(2);
    assert_eq!(h.state().tab, Tab::History);
    assert_eq!(h.state().history.rows().len(), 5);

    // Comparer
    h.state_mut().tab = Tab::Comparer;
    h.run_steps(3);
    assert!(has_label(&h, "比較する通信を 2 件"));
    h.get_by_label("ログ一覧へ").click();
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::History);
    assert!(has_label(&h, "条件に一致 5 件") && has_label(&h, "記録 全 5 件"));
    assert!(has_label(&h, "一覧の 5 件を") && has_label(&h, "HAR に保存…"), "一覧の行への操作は一覧の上に置く");
    h.state_mut().send_to_comparer(1);
    h.state_mut().tab = Tab::Comparer;
    h.run_steps(3);
    assert!(has_label(&h, "あと 1 件で比較"));
    h.state_mut().send_to_comparer(2);
    h.state_mut().tab = Tab::Comparer;
    h.run_steps(3);
    assert!(has_label(&h, "差分"), "差分の数が出る");
    // 長い URL を折り返すと Comparer のパネルが左へ広がり、差分の表が画面からはみ出していた
    for (id, text) in [(901, "a\nb\n"), (902, "a\nc\n")] {
        let label = format!("#{id} GET www.example.com/search/api/v1/suggestions?query=https%3A%2F%2Fexample.org%2Fabc&types=File;Site;People;Bookmark&scenario=AddressBar&session=00000000-0000-0000-0000-000000000000&request=11111111-1111-1111-1111-111111111111 → 200");
        let side = || crate::message_view::RenderedMessage::plain(text.into());
        h.state_mut().comparer.push(super::comparer_tab::CompareItem::new(id, label, [side(), side()]));
    }
    h.run_steps(3);
    for id in ["#901", "#902"] {
        let mut nodes = h.query_all_by_label_contains(id).peekable();
        assert!(nodes.peek().is_some());
        for n in nodes {
            let r = n.rect();
            assert!(r.left() >= 0.0 && r.right() <= 1400.0, "{id} が画面外: {r:?}");
        }
    }
    // A / B の間のつまみ（B の行番号の列のすぐ左）をドラッグすると幅が変わる
    let b_left = |h: &Harness<'_, PxApp>| h.get_by_label("B").rect().left();
    let before = b_left(&h);
    let at = egui::pos2(before - 48.0 - 12.0, 400.0);
    drag(&mut h, at, at - egui::vec2(200.0, 0.0));
    let moved = before - b_left(&h);
    assert!((190.0..=210.0).contains(&moved), "B が {moved} だけ左へ動く");

    // Repeater: 編集欄の下に Query・Cookie の表が出る
    h.state_mut().send_to_repeater(2);
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Repeater);
    assert!(has_label(&h, "パラメータ表") && has_label(&h, "Cookie"));
    assert!(h.query_all_by_value("x").next().is_some(), "Query の名前");
    // curl としてコピー
    h.state_mut().copy_request(2, super::copy_save::CopyAs::Code(crate::snippet::Format::Curl));
    assert!(h.state().status_message.contains("curl"), "{}", h.state().status_message);
    // タブは案件フォルダに保存し、開き直すと戻る
    h.state_mut().save_repeater(true);
    let saved = std::fs::read_to_string(h.state().project.as_ref().unwrap().repeater_path()).unwrap();
    assert!(saved.contains("/a/c?x=1"), "{saved}");
    h.state_mut().clear_repeater();
    assert_eq!(h.state().repeater.len(), 0);
    h.state_mut().load_repeater();
    h.run_steps(2);
    assert_eq!(h.state().repeater.len(), 1);
    assert!(h.query_all_by_value("x").next().is_some(), "戻したタブの Request");

    // Intercept: 止めたリクエストの横にも表が出る
    let head = b"GET /s?q=1 HTTP/1.1\r\nHost: example.com\r\nCookie: sid=abc\r\n\r\n".to_vec();
    let held = std::sync::Arc::new(px_proxy::HeldMessage {
        id: 1,
        direction: px_proxy::Direction::Request,
        scheme: "https",
        host: "example.com".into(),
        port: 443,
        method: "GET".into(),
        target: "/s?q=1".into(),
        status: None,
        head,
        body: Vec::new(),
    });
    let app = h.state_mut();
    app.intercept.version = app.proxy_ctx.interceptor().queue_version();
    app.intercept.checked = std::time::Instant::now();
    app.intercept.editors.insert(1, Editor::new(&held));
    app.intercept.held = vec![held];
    app.intercept.selected = Some(1);
    app.tab = Tab::Intercept;
    h.run_steps(3);
    assert!(h.query_all_by_value("sid").next().is_some(), "Cookie の名前");
    h.state_mut().intercept = Default::default();

    // 検出
    h.state_mut().tab = Tab::Findings;
    wait_until(&mut h, |a| a.findings.loaded());
    h.run_steps(3);
    assert!(has_label(&h, "ソフトウェアのバージョンを開示"));

    // 集計: TLS パススルーを除く 4 つのエンドポイント
    h.state_mut().tab = Tab::Endpoints;
    h.run_steps(3);
    assert!(has_label(&h, "4 エンドポイント"));
    assert!(has_label(&h, "表示 4 行 / 全 4 行"));
    assert!(has_label(&h, "網羅状況"));
    assert!(has_label(&h, "/a/c") && has_label(&h, "/big.bin"));

    h.state_mut().select_flow(2);
    h.state_mut().tab = Tab::Analysis;
    h.run_steps(3);
    assert!(has_label(&h, "横断検索"));
    assert!(has_label(&h, "▶ 条件に一致する 5 件を分析"));
    assert!(has_label(&h, "静的ファイルを隠す"), "通信分析は「ログ」の中にあり、絞り込み条件の下に出る");
    h.get_by_label("通信の構造").click();
    h.run_steps(3);
    h.get_by_label("JSON ツリー").click();
    h.run_steps(3);
    assert!(has_label(&h, "alice"));

    // 設定
    h.state_mut().tab = Tab::Settings;
    h.run_steps(2);
    assert!(has_label(&h, "上流プロキシを使う"));
    assert!(has_label(&h, "記録する Body の上限"));
    h.get_by_label("記録容量").click();
    h.run_steps(30);
    assert!(h.get_by_label("記録する Body の上限").rect().bottom() <= 900.);
    let original = h.state().settings.clone();
    h.get_by_label("このタブの設定を初期化…").click();
    h.run_steps(3);
    h.get_by_label("キャンセル").click();
    h.run_steps(3);
    assert_eq!(h.state().settings, original);
    h.state_mut().use_for_session(2, super::session_settings::SessionUse::Login);
    let mut settings = h.state().settings.clone();
    assert_eq!((settings.session.login.len(), settings.session.hosts.as_str()), (1, "example.com"));
    settings.session.enabled = true;
    settings.session.tokens.push(Default::default());
    settings.session.headers.push(Default::default());
    h.state_mut().apply_settings(settings.clone());
    h.run_steps(2);
    assert!(has_label(&h, "ログイン 1") && has_label(&h, "セッション維持を使う"));
    h.state_mut().load_settings();
    assert_eq!(h.state().settings, settings, "settings.toml から戻る");
    h.state_mut().apply_settings(Default::default());

    // ダミーサーバ: 追加すると / の応答が付いた状態で作られ、settings.toml に保存される
    h.state_mut().tab = Tab::Mock;
    h.run_steps(2);
    h.get_by_label("＋ ダミーサーバを追加").click();
    h.run_steps(3);
    assert_eq!(h.state().settings.mock_servers.len(), 1);
    assert_eq!(h.state().settings.mock_servers[0].routes[0].path, "/");
    assert!(has_label(&h, "ホスト名を入力してください"));
    h.get_by_label("＋ パスを追加").click();
    h.run_steps(3);
    assert_eq!(h.state().settings.mock_servers[0].routes.len(), 2);
    assert!(has_label(&h, "パスは / で始めてください"), "追加したパスは空");
    let saved = std::fs::read_to_string(h.state().project.as_ref().unwrap().settings_path()).unwrap();
    assert!(saved.contains("[[mock_servers]]"), "{saved}");

    // History の詳細条件: 本文検索（JSON の中身）。詳細条件の行も描画できる
    h.state_mut().tab = Tab::History;
    h.state_mut().history.filter_form.expanded = true;
    h.state_mut().history.filter.content.text = "ALICE".into();
    h.run_steps(3);
    wait_until(&mut h, |a| !a.history.scanning);
    assert_eq!(h.state().history.ids, [2], "大文字小文字を無視して Body を探す");
    assert!(has_label(&h, "所要時間") && has_label(&h, "詳細条件 (1)"));
    h.state_mut().history.filter.content.regex = true;
    h.state_mut().history.filter.content.text = "(".into();
    h.run_steps(2);
    wait_until(&mut h, |a| !a.history.scanning);
    assert_eq!(h.state().history.ids, [2], "正規表現が誤っていれば前の条件のまま");
    assert!(has_label(&h, "本文検索の正規表現"));
    h.state_mut().history.filter = Filter::default();
    h.run_steps(2);
    wait_until(&mut h, |a| !a.history.scanning);
    assert_eq!(h.state().history.ids.len(), 5);

    // 複数選択して色を付け、色で絞り込む
    h.state_mut().click_row(1, Modifiers::NONE);
    h.state_mut().click_row(2, Modifiers { shift: true, ..Modifiers::NONE });
    assert_eq!(h.state().history.picked.iter().copied().collect::<Vec<_>>(), [1, 2]);
    h.state_mut().set_color(vec![1, 2], Some(RowColor::Red));
    h.state_mut().history.filter.colors = RowColor::Red.bit();
    wait_until(&mut h, |a| a.history.ids == [1, 2]);

    // 削除は確認してから。消えた行はサイトマップからも消える
    h.state_mut().history.filter = Filter::default();
    h.run_steps(2);
    wait_until(&mut h, |a| !a.history.scanning);
    h.state_mut().request_delete(vec![1], "この通信".into());
    h.run_steps(2);
    assert!(has_label(&h, "元に戻せません"));
    h.get_by_label("削除する").click();
    h.run_steps(2);
    assert!(h.state().history.confirm_delete.is_none());
    wait_until(&mut h, |a| !a.history.scanning);
    assert_eq!(h.state().history.ids, [2, 3, 4, 5]);
    wait_until(&mut h, |a| a.history.total == 4 && a.history.pending_deletes.is_empty());
    h.state_mut().tab = Tab::SiteMap;
    h.run_steps(3);
    assert!(has_label(&h, "https://example.com  (1)"), "サイトマップを読み直す");

    // 表示メニュー（テーマ・文字の大きさ）は ui.toml に保存する
    h.state_mut().ui_prefs.mono_font = 16.0;
    h.state().ui_prefs.apply(&h.ctx);
    h.get_by_label("表示").click();
    h.run_steps(2);
    assert!(has_label(&h, "システムに合わせる"));
    h.get_by_label("ライト").click();
    h.run_steps(2);
    assert_eq!(h.state().ui_prefs.theme, super::prefs::ThemeChoice::Light);
    let saved = std::fs::read_to_string(tmp.path().join("appdata").join("pxproxy").join("ui.toml")).unwrap();
    assert!(saved.contains("theme = \"light\"") && saved.contains("mono_font = 16.0"), "{saved}");

    // 案件でも空でもないフォルダは開かない
    let other = tmp.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("memo.txt"), "x").unwrap();
    h.state_mut().open_project_dir(other.clone());
    assert!(h.state().project.as_ref().is_some_and(|p| p.dir().ends_with("smoke.pxproj")), "元の案件のまま");
    assert!(!px_store::Project::is_project_dir(&other));

    // 空のフォルダを開くと、新しい案件として初期化して開く
    let empty = tmp.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    h.state_mut().open_project_dir(empty.clone());
    h.run_steps(2);
    assert!(px_store::Project::is_project_dir(&empty));
    assert_eq!(h.state().project.as_ref().map(|p| p.manifest().name.as_str()), Some("empty"));
    assert!(h.state().history.ids.is_empty());
    assert!(h.state().status_message.contains("初期化しました"), "{}", h.state().status_message);

    // Intruder: 2 つの位置を Pitchfork で送り、結果・詳細・案件への保存を確認する。
    let path = h.state().project.as_ref().unwrap().intruder_path();
    let data = serde_json::json!({ "config": {
        "origin": "http://intruder.test",
        "text": "POST /?id=§0§ HTTP/1.1\nHost: intruder.test\nContent-Type: application/x-www-form-urlencoded\n\nx=§old§",
        "kind": "Pitchfork", "sets": [{"text":"one\ntwo"}, {"text":"a\nb"}], "concurrency": 2
    }});
    std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    h.state_mut().load_intruder();
    let settings = px_proxy::ProjectSettings {
        mock_servers: vec![px_proxy::MockServer { host: "intruder.test".into(), routes: vec![px_proxy::MockRoute {
            body: "{{query.id}}:{{form.x}}".into(), ..Default::default()
        }], ..Default::default() }], ..Default::default()
    };
    assert_eq!(h.state().proxy_ctx.set_settings(settings), None);
    h.get_by_label("連続送信").click();
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Intruder);
    assert!(has_label(&h, "送信予定: 2 件"));
    h.get_by_label("ペイロード").click();
    h.run_steps(3);
    assert!(has_label(&h, "位置 1（2 件）") && has_label(&h, "位置 2（2 件）"));
    h.get_by_label("▶ 開始").click();
    wait_until(&mut h, |a| a.intruder.show_results() && !a.intruder.running() && a.history.total == 4);
    h.run_steps(3);
    assert!(has_label(&h, "完了  2 / 2 件"), "基準の 2 件は件数に含めない");
    assert!(has_label(&h, "基準（元のリクエスト）: 200") && has_label(&h, "反射"));
    assert!(has_label(&h, "100% (+0)"), "ペイロードが埋め込まれただけなら基準と同じ");
    assert!(has_label(&h, "1: one | 2: a") && has_label(&h, "1: two | 2: b"));
    h.get_by_label("1: one | 2: a").click();
    h.run_steps(3);
    assert!(h.state().detail.is_some(), "結果を選ぶと Request / Response を表示する");
    let id = h.state().selected_flow_id.unwrap();
    let d = h.state().reader.as_ref().unwrap().detail(id).unwrap().unwrap();
    assert_eq!(d.summary.source, FlowSource::Intruder);
    assert_eq!(d.res_body, b"one:a");
    h.state_mut().save_intruder(true);
    let saved: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(saved["results"].as_array().unwrap().len(), 2);
    h.state_mut().clear_intruder();
    h.state_mut().load_intruder();
    h.run_steps(3);
    assert!(!h.state().intruder.running(), "案件を開き直しても自動で再送しない");
    assert!(has_label(&h, "1: one | 2: a"), "保存した結果が復元される");
    h.get_by_label("▶ 開始").click();
    h.run_steps(3);
    assert!(has_label(&h, "新しい連続送信を開始しますか？"));
    h.get_by_label("キャンセル").click();
    h.run_steps(3);
    assert!(!h.state().intruder.running());
    assert!(has_label(&h, "1: one | 2: a"));
    assert_eq!(h.state().history.total, 4);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap(), saved);
    h.state_mut().send_to_intruder(id);
    h.run_steps(3);
    assert!(has_label(&h, "置換位置: 2"), "ログの Query / form の値を自動で囲む");

    // 権限チェック: 診断対象を決めるまで始められず、更新系は許可するまで送らない
    h.state_mut().tab = Tab::AccessCheck;
    h.set_size(egui::vec2(800., 500.));
    h.run_steps(3);
    assert!(!h.state().shows_flow_detail());
    assert!(has_label(&h, "本人だけが読める請求書"));
    assert!(has_label(&h, "このチェックは不要"));
    assert!(has_label(&h, "事前に通信ログが必要"));
    assert!(has_label(&h, "ログにない画面や操作は確認できません"));
    assert!(has_label(&h, "① 調べる通信を登録 → ② 比べる利用者を設定"));
    h.set_size(egui::vec2(1400., 900.));
    h.run_steps(3);
    assert!(has_label(&h, "まだ登録がありません"));
    assert!(has_label(&h, "「ログ」を開いて追加する"));
    assert!(!has_label(&h, "静的ファイルを隠す"), "チェックの画面はログの絞り込み条件を使わない");
    assert!(has_label(&h, "① で調べる通信を登録してください"));
    assert!(has_label(&h, "実際に送り直します") && has_label(&h, "まだ比較していません"));
    h.state_mut().add_to_access_check(&[id, id]);
    h.run_steps(3);
    assert!(has_label(&h, "登録 1 件") && has_label(&h, &format!("#{id}  ")));
    assert!(has_label(&h, "通信 1 件 × 利用者 1 人") && has_label(&h, "送信先にしてよいホストが未設定です"));
    assert!(!has_label(&h, "① で調べる通信を登録してください"));
    let mut settings = h.state().proxy_ctx.settings().source.clone();
    settings.scope.include.push(px_proxy::ScopeRule { host: "intruder.test".into(), ..Default::default() });
    settings.access_check.interval_ms = 0;
    h.state_mut().apply_settings(settings.clone());
    h.run_steps(2);
    h.get_by_label("▶ 開始").click();
    wait_until(&mut h, |a| !a.access_check.running() && !a.access_check.verdicts().is_empty());
    assert_eq!(h.state().access_check.verdicts(), [Verdict::Skipped]);
    settings.access_check.allow_updates = true;
    h.state_mut().apply_settings(settings);
    h.run_steps(2);
    h.get_by_label("▶ 開始").click();
    wait_until(&mut h, |a| !a.access_check.running() && a.access_check.verdicts() == [Verdict::Same]);
    h.run_steps(3);
    assert!(has_label(&h, "200 → 200") && has_label(&h, "100%"));
    assert!(has_label(&h, "要確認 1") && has_label(&h, "同じ応答 1"), "判定ごとの件数のボタン");
    assert!(has_label(&h, "件数は確認済みの画面数ではありません"));
    wait_until(&mut h, |a| a.history.total == 6);
    h.get_by_label("200 → 200").click();
    h.run_steps(3);
    assert!(h.state().shows_flow_detail());
    let sent = h.state().selected_flow_id.unwrap();
    assert_eq!(h.state().reader.as_ref().unwrap().detail(sent).unwrap().unwrap().summary.source, FlowSource::AccessCheck);

    // 能動チェック: 更新系は許可するまで送らず、許可すると同時に送り、どれも成功したら要確認にする
    h.state_mut().tab = Tab::ActiveCheck;
    h.set_size(egui::vec2(800., 500.));
    h.run_steps(3);
    for text in ["ログをもとに新しい通信", "追加の送信は不要", "事前に通信ログが必要", "全画面を自動で巡回"] {
        let label = h.get_by_label_contains(text);
        assert!(label.rect().bottom() <= 500., "{text}");
    }
    h.set_size(egui::vec2(1400., 900.));
    h.state_mut().add_to_active_check(&[id]);
    h.run_steps(3);
    // 種類を選ぶと、その説明と設定に変わる。項目をすべて外すと始められない
    h.get_by_label("値の改ざん").click();
    h.run_steps(3);
    assert!(has_label(&h, "実際の注文・金額・権限が変わる可能性があります"));
    h.get_by_label("入力値の解釈").click();
    h.run_steps(3);
    assert!(has_label(&h, "送信の回数はパラメータの数で変わります"));
    for name in ["SQL", "テンプレート式", "OS コマンド", "ファイルのパス", "転送先", "応答ヘッダ"] {
        h.get_by_label(name).click();
        h.run_steps(1);
    }
    h.run_steps(3);
    assert!(has_label(&h, "② で調べる項目を選んでください"));
    h.state_mut().active_check.use_race(2, false);
    h.run_steps(3);
    assert!(has_label(&h, "登録 1 件"));
    assert!(has_label(&h, "未実行"));
    assert!(has_label(&h, "1 回だけのはずの処理が重複して成功しないか"), "選んだ種類で何をするかを書く");
    assert!(has_label(&h, "記録された通信は「ログ」に残ります"));
    h.get_by_label("送信内容を確認…").click();
    h.run_steps(3);
    assert!(has_label(&h, "実際に通信を送信しますか？"));
    assert!(has_label(&h, "送信せずに戻れます"));
    h.get_by_label("キャンセル").click();
    h.run_steps(3);
    assert!(!h.state().active_check.running());
    assert!(h.state().active_check.findings().is_empty());
    h.get_by_label("送信内容を確認…").click();
    h.run_steps(3);
    h.get_by_label("送信を開始する").click();
    wait_until(&mut h, |a| !a.active_check.running() && !a.active_check.findings().is_empty());
    assert_eq!(h.state().active_check.findings(), [ActiveFinding::Skipped]);
    h.state_mut().active_check.use_race(2, true);
    h.run_steps(2);
    h.get_by_label("送信内容を確認…").click();
    h.run_steps(3);
    h.get_by_label("送信を開始する").click();
    wait_until(&mut h, |a| !a.active_check.running() && a.active_check.findings() == [ActiveFinding::Interesting]);
    h.run_steps(3);
    assert!(has_label(&h, "2/2 件が 2xx。重複して成功していないか確認してください"));
    assert!(has_label(&h, "サイト全体の安全性は判断できません"));
    assert!(has_label(&h, "要確認 1"));
    wait_until(&mut h, |a| a.history.total == 8);
    h.get_by_label("2/2 件が 2xx。重複して成功していないか確認してください").click();
    h.run_steps(3);
    let sent = h.state().selected_flow_id.unwrap();
    assert_eq!(h.state().reader.as_ref().unwrap().detail(sent).unwrap().unwrap().summary.source, FlowSource::Check);

    h.state_mut().close_project();
    drop(h);
    filter_is_restored_per_project(tmp.path());
}

/// APPDATA を差し替えた `every_tab_renders_recorded_traffic` から呼ぶ（案件を開くと「最近の案件」に書くため）。
fn filter_is_restored_per_project(tmp: &std::path::Path) {
    let paths = ["a", "b"].map(|n| tmp.join(format!("{n}.pxproj")));
    for p in &paths {
        recorded_project(p);
    }
    let mut h = Harness::builder()
        .with_size([1400.0, 900.0])
        .build_eframe(|cc| PxApp::new(cc.egui_ctx.clone(), Default::default()).expect("アプリを起動できる"));
    h.state_mut().open_project_dir(paths[0].clone());
    wait_until(&mut h, |a| a.history.ids.len() == 5);
    h.state_mut().history.filter.text = "files.example".into();
    wait_until(&mut h, |a| a.history.ids.len() == 1);
    assert!(h.state().project.as_ref().unwrap().filter_path().exists(), "閉じなくても保存する（強制終了に備える）");
    // 別の案件には持ち越さず、戻ると元の条件になる
    h.state_mut().open_project_dir(paths[1].clone());
    wait_until(&mut h, |a| a.history.ids.len() == 5);
    assert!(h.state().history.filter.is_default());
    h.state_mut().open_project_dir(paths[0].clone());
    wait_until(&mut h, |a| a.history.ids.len() == 1);
    assert_eq!(h.state().history.filter.text, "files.example");
    // 解除した状態も残る
    h.get_by_label("絞り込みを解除").click();
    wait_until(&mut h, |a| a.history.ids.len() == 5);
    h.state_mut().close_project();
    h.state_mut().open_project_dir(paths[0].clone());
    wait_until(&mut h, |a| a.history.ids.len() == 5);
    assert!(h.state().history.filter.is_default());
}
