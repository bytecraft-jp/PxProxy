//! サイトマップの「画面」表示: HTML の画面を最初に開いた順に並べ、それぞれの下にその画面から出た遷移を並べる。
//! 画面は親子にしない（どの画面にもあるメニューから開いた画面が、たまたまその時の画面の下に入らないように）。
//!
//! - 画面: HTML と判定した通信（Sec-Fetch-Dest: document など）のうちリダイレクト以外。メソッド + パスで 1 つにまとめる
//! - 遷移元: リクエストの Referer と同じ URL の画面（同じ URL を何度も開いていれば最後のもの）
//! - 3xx の応答は Location を覚えておき、その URL を開いたときに 1 つの遷移としてつなぐ
//! - ボタン名・リンクの文字: 遷移元の HTML のフォームの送信先 / リンクの href と突き合わせる
//! - XHR は Referer の画面にまとめる

mod page_parser;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use egui::RichText;
use egui::collapsing_header::CollapsingState;
use px_store::{FlowKind, PageRow, Reader};

use page_parser::{form_params, parse_page, strip_fragment, strip_query};
pub(super) use page_parser::resolve;

/// HTML を解析する上限（これより後ろのフォーム・リンクは見ない）
const MAX_PARSE: usize = 2 * 1024 * 1024;
/// 続きを待っているリダイレクトの数の上限
const MAX_PENDING: usize = 256;
/// 画面名を表示する最大の文字数
const MAX_NAME: usize = 40;

/// 画面の識別子。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ScreenKey {
    origin: String,
    pub(super) method: String,
    /// クエリを除いたパス
    pub(super) path: String,
}

struct Screen {
    key: ScreenKey,
    /// `<title>`（なければ `<h1>`）
    title: Option<String>,
    /// この画面を表示した通信と、ここへ来るまでのリダイレクト
    flows: Vec<i64>,
    /// この画面から出た遷移（最初に見た順）
    edges: Vec<Edge>,
    /// 画面内の XHR: (メソッド, パス) → 通信の ID
    xhr: BTreeMap<(String, String), Vec<i64>>,
    /// 最初に表示したときの HTML にあったフォームとリンク
    page: Page,
}

impl Screen {
    fn name(&self) -> String {
        match &self.title {
            Some(t) if t.chars().count() > MAX_NAME => format!("{}…", t.chars().take(MAX_NAME).collect::<String>()),
            Some(t) => t.clone(),
            None => self.key.path.clone(),
        }
    }

    /// まだ送っていないフォーム（同じ送信先への XHR があれば、JS で送ったものとみなす）。
    fn unused_forms(&self) -> impl Iterator<Item = &Form> {
        self.page.forms.iter().filter(|f| !f.used && !self.xhr.contains_key(&(f.method.clone(), f.path.clone())))
    }
}

/// 画面から画面への遷移。
struct Edge {
    to: usize,
    /// ボタン名・リンクの文字（分かれば）
    label: Option<String>,
    /// "FORM" / "LINK"（分からなければ None）
    via: Option<&'static str>,
    /// 最初のリクエスト: `POST /entry/register`
    request: String,
    /// その後: ` › 302 › GET /entry/done · 200`
    rest: String,
    count: u32,
}

/// 遷移の途中（リダイレクトの続きを待っているもの）。
struct Step {
    from: Option<usize>,
    label: Option<String>,
    via: Option<&'static str>,
    request: String,
    rest: String,
    flows: Vec<i64>,
}

#[derive(Default)]
struct Page {
    forms: Vec<Form>,
    /// リンク先の URL（フラグメントを除く）→ リンクの文字
    links: HashMap<String, String>,
}

struct Form {
    /// 大文字
    method: String,
    /// 送信先の URL（クエリ・フラグメントを除く）
    action: String,
    /// 送信先のパス
    path: String,
    buttons: Vec<Button>,
    /// この画面から送ったことがある
    used: bool,
}

impl Form {
    fn labels(&self) -> Option<String> {
        let labels: Vec<&str> = self.buttons.iter().map(|b| b.label.as_str()).collect();
        (!labels.is_empty()).then(|| labels.join(" / "))
    }

    /// 送ったパラメータに name=value があるボタンの名前。分からなければ全ボタンの名前。
    fn label_for(&self, params: &[(String, String)]) -> Option<String> {
        self.buttons
            .iter()
            .find(|b| b.name.as_ref().is_some_and(|n| params.iter().any(|(k, v)| k == n && *v == b.value)))
            .map(|b| b.label.clone())
            .or_else(|| self.labels())
    }
}

struct Button {
    name: Option<String>,
    value: String,
    label: String,
}

#[derive(Default)]
pub(super) struct ScreenMap {
    screens: Vec<Screen>,
    index: HashMap<ScreenKey, usize>,
    /// URL（フラグメントを除く）→ 最後にその URL で表示した画面
    by_url: HashMap<String, usize>,
    /// 同上（クエリも除く）
    by_path: HashMap<String, usize>,
    /// リダイレクト先の URL → そこまでの遷移
    pending: HashMap<String, Step>,
    last_id: i64,
    /// 選んだ画面。None なら全体
    pub(super) selected: Option<ScreenKey>,
}

impl ScreenMap {
    /// ツリーを作り直す（次の `update` で全件を読み直す）。選んだ画面はそのまま。
    pub(super) fn reset(&mut self) {
        *self = Self { selected: self.selected.take(), ..Self::default() };
    }

    pub(super) fn is_empty(&self) -> bool {
        self.screens.is_empty()
    }

    /// 新しく記録された通信をツリーに足す。
    pub(super) fn update(&mut self, reader: &Reader, in_scope_only: bool) -> px_store::Result<()> {
        let end = reader.max_id()?;
        for row in reader.page_rows_after(self.last_id, in_scope_only)? {
            self.last_id = row.id;
            self.add(reader, &row)?;
        }
        self.last_id = self.last_id.max(end);
        Ok(())
    }

    /// 選んだ画面の通信（画面・リダイレクト・XHR）の ID。画面を選んでいなければ None。
    pub(super) fn selected_ids(&self) -> Option<Vec<i64>> {
        let key = self.selected.as_ref()?;
        let mut ids: Vec<i64> = match self.index.get(key) {
            Some(&i) => {
                let s = &self.screens[i];
                s.flows.iter().chain(s.xhr.values().flatten()).copied().collect()
            }
            None => Vec::new(),
        };
        ids.sort_unstable();
        ids.dedup();
        Some(ids)
    }

    /// Referer の URL で表示していた画面。
    fn screen_at(&self, referer: &str) -> Option<usize> {
        let url = strip_fragment(referer);
        self.by_url.get(url).or_else(|| self.by_path.get(strip_query(url))).copied()
    }

    fn add(&mut self, reader: &Reader, row: &PageRow) -> px_store::Result<()> {
        let req = String::from_utf8_lossy(&row.req_head);
        let from = px_store::header_value(&req, "referer").and_then(|r| self.screen_at(r));
        let path = strip_query(&row.target).to_string();
        if row.kind == FlowKind::Xhr {
            if let Some(from) = from {
                self.screens[from].xhr.entry((row.method.clone(), path)).or_default().push(row.id);
            }
            return Ok(());
        }
        let Some(detail) = reader.detail(row.id)? else { return Ok(()) };
        let origin = px_store::url::origin(&row.scheme, &row.host, row.port);
        let url = format!("{origin}{}", strip_fragment(&row.target));
        let request = format!("{} {path}", row.method);
        // リダイレクトの続きなら、最初のリクエストの遷移元・ボタン名を引き継ぐ
        let mut step = match self.pending.remove(&url) {
            Some(mut step) => {
                step.rest.push_str(&format!(" › {request}"));
                step
            }
            None => {
                let (label, via) = match from {
                    Some(from) => self.source_of(from, &row.method, &url, &detail.req_body),
                    None => (None, None),
                };
                Step { from, label, via, request, rest: String::new(), flows: Vec::new() }
            }
        };
        step.flows.push(row.id);
        let status = row.status.unwrap_or(0);
        let res = row.res_head.as_deref().map(String::from_utf8_lossy).unwrap_or_default();
        if (300..400).contains(&status) {
            if let Some(location) = px_store::header_value(&res, "location").and_then(|l| resolve(&url, l)) {
                step.rest.push_str(&format!(" › {status}"));
                if self.pending.len() >= MAX_PENDING {
                    self.pending.clear();
                }
                self.pending.insert(location, step);
            }
            return Ok(());
        }
        if !px_store::content_type(row.res_head.as_deref()).is_some_and(|c| c.contains("html")) {
            return Ok(());
        }
        step.rest.push_str(&format!(" · {status}"));

        let key = ScreenKey { origin, method: row.method.clone(), path };
        let to = match self.index.get(&key) {
            Some(&i) => i,
            None => {
                let encoding = px_store::header_value(&res, "content-encoding").unwrap_or_default().to_ascii_lowercase();
                let body = match px_store::decode_content(&encoding, &detail.res_body) {
                    Ok(Some(d)) => Cow::Owned(d),
                    _ => Cow::Borrowed(detail.res_body.as_slice()),
                };
                let html = String::from_utf8_lossy(&body[..body.len().min(MAX_PARSE)]);
                let (title, page) = parse_page(&html, &url);
                self.screens.push(Screen {
                    key: key.clone(),
                    title,
                    flows: Vec::new(),
                    edges: Vec::new(),
                    xhr: BTreeMap::new(),
                    page,
                });
                self.index.insert(key, self.screens.len() - 1);
                self.screens.len() - 1
            }
        };
        self.screens[to].flows.extend(&step.flows);
        if let Some(from) = step.from {
            let edges = &mut self.screens[from].edges;
            match edges.iter_mut().find(|e| e.to == to && e.label == step.label && e.request == step.request && e.rest == step.rest) {
                Some(e) => e.count += 1,
                None => edges.push(Edge {
                    to,
                    label: step.label,
                    via: step.via,
                    request: step.request,
                    rest: step.rest,
                    count: 1,
                }),
            }
        }
        self.by_path.insert(strip_query(&url).to_string(), to);
        self.by_url.insert(url, to);
        Ok(())
    }

    /// 画面 `from` の HTML から、`method` で `url` へ送ったフォーム / リンクを探す。
    fn source_of(&mut self, from: usize, method: &str, url: &str, body: &[u8]) -> (Option<String>, Option<&'static str>) {
        let page = &mut self.screens[from].page;
        if let Some(form) = page.forms.iter_mut().find(|f| f.method == method && f.action == strip_query(url)) {
            form.used = true;
            return (form.label_for(&form_params(url, body)), Some("FORM"));
        }
        if method == "GET"
            && let Some(text) = page.links.get(url)
        {
            return (Some(text.clone()), Some("LINK"));
        }
        (None, None)
    }

    /// すべての画面の折りたたみを開く / 閉じる。
    pub(super) fn set_open_all(&self, ctx: &egui::Context, open: bool) {
        for s in &self.screens {
            let mut state = CollapsingState::load_with_default_open(ctx, screen_id(&s.key), true);
            state.set_open(open);
            state.store(ctx);
        }
    }

    /// 画面を並べて表示する。画面を選んだら `select` に入れる。
    /// 絞り込み条件に一致した通信（`shown`）で表示した画面だけを出す。
    pub(super) fn tree(&self, ui: &mut egui::Ui, select: &mut Option<Option<ScreenKey>>, shown: &std::collections::HashSet<i64>) {
        let mut any = false;
        for i in 0..self.screens.len() {
            if self.screens[i].flows.iter().any(|id| shown.contains(id)) {
                any = true;
                self.screen_node(ui, i, select);
            }
        }
        if !any && !self.screens.is_empty() {
            ui.label(RichText::new("条件に一致する画面がありません").weak());
        }
    }

    /// 1 画面を表示する（遷移・XHR・未実行のフォームがあれば折りたたみ）。
    fn screen_node(&self, ui: &mut egui::Ui, i: usize, select: &mut Option<Option<ScreenKey>>) {
        let s = &self.screens[i];
        let selected = self.selected.as_ref() == Some(&s.key);
        let header = |ui: &mut egui::Ui| {
            let resp = ui.selectable_label(selected, RichText::new(s.name()).strong());
            ui.label(RichText::new(format!("{} {}", s.key.method, s.key.path)).weak());
            resp
        };
        let has_body = !s.edges.is_empty() || !s.xhr.is_empty() || s.unused_forms().next().is_some();
        let resp = if has_body {
            let (_, header, _) = CollapsingState::load_with_default_open(ui.ctx(), screen_id(&s.key), true)
                .show_header(ui, header)
                .body(|ui| self.screen_body(ui, i, select));
            header.inner
        } else {
            ui.horizontal(|ui| {
                // 折りたたみボタンの分だけ下げて、兄弟の見出しと揃える
                ui.add_space(ui.spacing().indent);
                header(ui)
            })
            .inner
        };
        if resp.clicked() {
            *select = Some(Some(s.key.clone()));
        }
    }

    fn screen_body(&self, ui: &mut egui::Ui, i: usize, select: &mut Option<Option<ScreenKey>>) {
        let s = &self.screens[i];
        let indent = ui.spacing().indent;
        for ((method, path), ids) in &s.xhr {
            ui.horizontal(|ui| {
                ui.add_space(indent);
                ui.label(RichText::new(format!("XHR ×{}", ids.len())).weak());
                ui.label(format!("{method} {path}"));
            });
        }
        for e in &s.edges {
            // 同じリクエストで行き先・ステータスが分かれたもの
            let branch = s.edges.iter().filter(|o| o.request == e.request).count() > 1;
            let to = &self.screens[e.to];
            ui.horizontal(|ui| {
                ui.add_space(indent);
                if let Some(label) = &e.label {
                    ui.label(format!("「{label}」"));
                }
                let name = if e.to == i { "↻ この画面".to_string() } else { format!("→ {}", to.name()) };
                let selected = self.selected.as_ref() == Some(&to.key);
                if ui.selectable_label(selected, name).on_hover_text("この画面の通信を一覧に表示します").clicked() {
                    *select = Some(Some(to.key.clone()));
                }
                route_labels(ui, e, branch);
            });
        }
        for f in s.unused_forms() {
            ui.horizontal(|ui| {
                ui.add_space(indent);
                ui.label(RichText::new("未実行").weak().italics())
                    .on_hover_text("HTML にあるが、この画面からまだ送っていないフォーム");
                let mut text = format!("FORM {} {}", f.method, f.path);
                if let Some(labels) = f.labels() {
                    text.push_str(&format!("  「{labels}」"));
                }
                ui.label(RichText::new(text).weak());
            });
        }
    }
}

/// 分岐の印と、遷移のリクエスト・リダイレクト・ステータス。
fn screen_id(key: &ScreenKey) -> egui::Id {
    egui::Id::new(("screen_map", key))
}

fn route_labels(ui: &mut egui::Ui, e: &Edge, branch: bool) {
    // 経路は長くなりがちなので、印は先に出す（ペインが狭くても見えるように）
    if branch {
        ui.label(RichText::new("分岐").color(ui.visuals().warn_fg_color))
            .on_hover_text("同じリクエストで、行き先かステータスが分かれています");
    }
    let mut text = String::new();
    if let Some(via) = e.via {
        text.push_str(via);
        text.push(' ');
    }
    text.push_str(&e.request);
    text.push_str(&e.rest);
    if e.count > 1 {
        text.push_str(&format!("  ×{}", e.count));
    }
    ui.label(RichText::new(text).weak());
}

#[cfg(test)]
mod tests {
    use super::*;
    use px_store::{FlowSource, NewFlow, Project};

    fn doc(id: u8, method: &str, target: &str, referer: Option<&str>, status: u16, res_head: &str, body: &str) -> NewFlow {
        let mut req = format!("{method} {target} HTTP/1.1\r\nHost: example.com\r\nSec-Fetch-Dest: document\r\n");
        if let Some(r) = referer {
            req.push_str(&format!("Referer: https://example.com{r}\r\n"));
        }
        req.push_str("\r\n");
        NewFlow {
            source: FlowSource::Proxy,
            started_at_us: i64::from(id),
            duration_us: 1,
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            method: method.into(),
            target: target.into(),
            status: Some(status),
            req_head: req.into_bytes(),
            req_body: if method == "POST" { b"act=ok".to_vec() } else { Vec::new() },
            res_head: Some(format!("HTTP/1.1 {status} X\r\n{res_head}\r\n").into_bytes()),
            res_body: body.as_bytes().to_vec(),
            error: None,
            orig_request: None,
            orig_response: None,
            req_body_total: None,
            res_body_total: None,
            timing: None,
        }
    }

    #[test]
    fn builds_screen_tree() {
        let html = "Content-Type: text/html; charset=utf-8\r\n";
        let tmp = tempfile::tempdir().unwrap();
        let project = Project::create(tmp.path().join("t.pxproj"), None).unwrap();
        let sink = project.sink();
        sink.submit(doc(1, "GET", "/entry/new", None, 200, html,
            r#"<title>登録画面</title><form action="confirm" method="post"><button>確認へ進む</button></form>"#));
        let mut xhr = doc(2, "POST", "/api/draft", Some("/entry/new"), 200, "Content-Type: application/json\r\n", "{}");
        xhr.req_head = b"POST /api/draft HTTP/1.1\r\nSec-Fetch-Dest: empty\r\nReferer: https://example.com/entry/new\r\n\r\n".to_vec();
        sink.submit(xhr);
        sink.submit(doc(3, "POST", "/entry/confirm", Some("/entry/new"), 200, html,
            r#"<title>確認画面</title><form action="/entry/back" method="post"><button>戻る</button></form>
               <form action="/entry/register" method="post"><button name="act" value="ok">登録する</button></form>
               <form action="/entry/cancel" method="post"><button>やめる</button></form>"#));
        sink.submit(doc(4, "POST", "/entry/back", Some("/entry/confirm"), 200, html, "<title>登録画面</title>"));
        sink.submit(doc(5, "POST", "/entry/confirm", Some("/entry/back"), 200, html, "<title>確認画面</title>"));
        sink.submit(doc(6, "POST", "/entry/register", Some("/entry/confirm"), 302, "Location: done\r\n", ""));
        sink.submit(doc(7, "GET", "/entry/done", Some("/entry/confirm"), 200, html, "<title>完了</title>"));
        sink.submit(doc(8, "POST", "/entry/register", Some("/entry/confirm"), 200, html, "<title>確認画面（エラー）</title>"));
        drop(sink);
        let reader = project.reader().unwrap();
        for _ in 0..100 {
            if reader.count().unwrap() == 8 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let mut map = ScreenMap::default();
        map.update(&reader, false).unwrap();
        let names: Vec<String> = map.screens.iter().map(Screen::name).collect();
        assert_eq!(names, ["登録画面", "確認画面", "登録画面", "完了", "確認画面（エラー）"]);
        let [new, confirm, back, done, error] = [0, 1, 2, 3, 4];
        assert_eq!(map.screens[new].xhr[&("POST".into(), "/api/draft".into())], [2]);
        let edge = &map.screens[new].edges[0];
        assert_eq!((edge.to, edge.label.as_deref(), edge.via), (confirm, Some("確認へ進む"), Some("FORM")));

        let edges: Vec<(usize, Option<&str>, String)> = map.screens[confirm]
            .edges
            .iter()
            .map(|e| (e.to, e.label.as_deref(), format!("{}{}", e.request, e.rest)))
            .collect();
        assert_eq!(
            edges,
            [
                (back, Some("戻る"), "POST /entry/back · 200".into()),
                (done, Some("登録する"), "POST /entry/register › 302 › GET /entry/done · 200".into()),
                (error, Some("登録する"), "POST /entry/register · 200".into()),
            ]
        );
        // /entry/back の画面からも確認画面へ遷移した
        assert_eq!(map.screens[back].edges[0].to, confirm);
        let unused: Vec<&str> = map.screens[confirm].unused_forms().map(|f| f.path.as_str()).collect();
        assert_eq!(unused, ["/entry/cancel"]);
        assert_eq!(map.screens[done].flows, [6, 7], "リダイレクトも画面の通信に含める");

        map.selected = Some(map.screens[new].key.clone());
        assert_eq!(map.selected_ids(), Some(vec![1, 2]));

        // 差分だけ読む
        map.update(&reader, false).unwrap();
        assert_eq!(map.screens.len(), 5);
    }
}
