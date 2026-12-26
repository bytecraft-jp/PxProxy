//! ログのスナップショットから読み取り専用のレポートを作る。
mod search;
mod traffic;
mod inspect;
mod script_api;

use super::PxApp;
use egui::RichText;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc};
use traffic::Report;

#[derive(Default, Copy, Clone, PartialEq, Eq)]
enum Mode { #[default] Search, Groups, Timeline, Cookies, ScriptApi, Inspect }

const MODES: [(Mode,&str);6] = [(Mode::Search,"横断検索"),(Mode::Groups,"応答グループ"),(Mode::Timeline,"タイムライン"),
    (Mode::Cookies,"Cookie 履歴"),(Mode::ScriptApi,"JS の API"),(Mode::Inspect,"通信の構造")];
const GROUPS: [&str;6] = ["本文一致","JSON 構造","HTML 構造","ステータス","Content-Type","本文サイズ"];

struct Job {
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<Result<Report,String>>,
    title: String,
    mode: Mode,
    query: search::Query,
    by: usize,
}

impl Drop for Job {
    fn drop(&mut self) { self.stop.store(true,Ordering::Relaxed); }
}

struct Page {
    title: String,
    mode: Mode,
    query: search::Query,
    by: usize,
    report: Report,
    group: Option<String>,
    related: Option<i64>,
}

#[derive(Default)]
pub(super) struct State {
    mode: Mode,
    query: search::Query,
    by: usize,
    job: Option<Job>,
    pages: Vec<Page>,
    active: usize,
    message: String,
    inspector: inspect::Inspector,
}

impl State {
    fn poll(&mut self) {
        let Some(job) = &self.job else { return };
        match job.rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => self.message = "分析が中断されました".into(),
            Ok(Err(e)) => self.message = e,
            Ok(Ok(report)) => {
                if self.pages.len() == 8 { self.pages.remove(0); }
                self.active = self.pages.len();
                self.pages.push(Page { title:job.title.clone(), mode:job.mode, query:job.query.clone(), by:job.by,
                    report, group:None, related:None });
                self.message.clear();
            }
        }
        self.job = None;
    }

    fn start(&mut self, rt: &tokio::runtime::Runtime, ctx: egui::Context, reader: px_store::Reader, mut ids: Vec<i64>) {
        let mode = self.mode;
        let by = self.by;
        let matcher = if mode == Mode::Search {
            match self.query.compile() {
                Ok(m) => Some(m),
                Err(e) => { self.message = e; return; }
            }
        } else { None };
        let title = match mode {
            Mode::Search => px_store::truncate_str(&self.query.input, 36).to_string(),
            Mode::Groups => GROUPS[by].into(),
            _ => MODES.iter().find(|(m,_)| *m == mode).unwrap().1.into(),
        };
        ids.sort_unstable();
        ids.dedup();
        let (tx,rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        self.message = format!("{} 件を分析中…",ids.len());
        self.job = Some(Job { stop: stop.clone(), rx, title, mode, query:self.query.clone(), by });
        rt.spawn_blocking(move || {
            let _ = tx.send(traffic::scan(&reader,&ids,mode,by,matcher,&stop));
            ctx.request_repaint();
        });
    }
}

fn mode_help(mode: Mode) -> &'static str {
    match mode {
        Mode::Search => "ヘッダ・本文をまとめて検索し、一致した通信を並べます（AND / OR が使えます）。",
        Mode::Groups => "応答の本文・構造・ステータスなどが同じ通信をグループにまとめます。",
        Mode::Timeline => "通信を時刻順に並べ、所要時間と、Referer・Location からの関連を表示します。",
        Mode::Cookies => "Cookie の送信と Set-Cookie を、ホストと名前ごとに時系列で並べます。",
        Mode::ScriptApi => "JavaScript と HTML に書かれた API のパスを抜き出し、まだ記録に無いものを探します。",
        Mode::Inspect => "選んだ 1 件の通信の Query・JSON などの構造を表示します。ログや分析結果で行を選んでください。",
    }
}

impl PxApp {
    pub(super) fn analysis_tab(&mut self, ui: &mut egui::Ui) {
        let a = &mut self.analysis;
        a.poll();
        ui.horizontal_wrapped(|ui| {
            for (m,label) in MODES { ui.selectable_value(&mut a.mode,m,label).on_hover_text(mode_help(m)); }
        });
        ui.label(RichText::new(mode_help(a.mode)).weak());
        ui.separator();
        match a.mode {
            Mode::Search => a.query.controls(ui),
            Mode::Groups => { ui.horizontal_wrapped(|ui| {
                for (i,g) in GROUPS.iter().enumerate() { ui.selectable_value(&mut a.by,i,*g); }
            }); }
            Mode::Inspect => {
                if let Some(r) = &self.reader { a.inspector.show(ui, r, self.selected_flow_id); }
                return;
            }
            Mode::Timeline => { ui.weak("関連は Referer・Location と記録順からの推定です。棒は記録開始からの位置と所要時間を表します。"); }
            Mode::ScriptApi => { ui.weak("通信は送りません。「記録なし」は、書かれているのに一度も通信していないパスです。組み立てて作る URL は見つけられません。"); }
            Mode::Cookies => { ui.weak("ホストと名前で分類し、値はハッシュの先頭12桁で表示します。"); }
        }
        ui.horizontal_wrapped(|ui| {
            if a.job.is_some() {
                ui.spinner();
                if ui.button("中止").clicked() { a.job = None; a.message.clear(); }
            } else {
                let run = ui.add_enabled(!self.history.ids.is_empty(), egui::Button::new(format!("▶ 条件に一致する {} 件を分析", self.history.ids.len())))
                    .on_disabled_hover_text("条件に一致する通信がありません").clicked();
                let refine = ui.add_enabled(!a.pages.is_empty(),egui::Button::new("表示中の分析結果だけで分析"))
                    .on_hover_text("いま表示している分析結果の通信のうち、上の条件にも一致するものだけを対象に、もう一度分析します").clicked();
                if (run || refine) && let Some(p) = &self.project {
                    let ids = if refine {
                        let page = &a.pages[a.active];
                        let allowed: std::collections::HashSet<_> = self.history.ids.iter().copied().collect();
                        page.indices().iter().map(|&i| page.report.rows[i].id).filter(|id| allowed.contains(id)).collect()
                    } else { self.history.ids.clone() };
                    match p.reader() {
                        Ok(r) => a.start(&self.runtime,ui.ctx().clone(),r,ids),
                        Err(e) => a.message = e.to_string(),
                    }
                }
            }
            ui.label(&a.message);
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            for (i,p) in a.pages.iter().enumerate() {
                if ui.selectable_label(i == a.active,format!("{}  ({})",p.title,p.report.rows.len())).clicked() {
                    a.active = i;
                    a.mode = p.mode;
                    a.query = p.query.clone();
                    a.by = p.by;
                }
            }
            if !a.pages.is_empty() && ui.small_button("結果を閉じる").clicked() {
                a.pages.remove(a.active);
                a.active = a.active.min(a.pages.len().saturating_sub(1));
            }
        });
        if let Some(page) = a.pages.get_mut(a.active)
            && let Some(id) = page.show(ui,self.selected_flow_id) {
            a.mode = Mode::Inspect;
            self.select_flow(id);
        }
    }
}

impl Page {
    fn indices(&self) -> std::borrow::Cow<'_, [usize]> {
        if let Some(key) = &self.group && let Some(indices) = self.report.groups.get(key) { return indices.as_slice().into(); }
        if let Some(id) = self.related {
            let parent = self.report.rows.iter().find(|r| r.id == id).and_then(|r| r.parent);
            return self.report.rows.iter().enumerate().filter_map(|(i,r)|
                (r.id == id || r.parent == Some(id) || Some(r.id) == parent).then_some(i)).collect::<Vec<_>>().into();
        }
        (0..self.report.rows.len()).collect::<Vec<_>>().into()
    }

    fn show(&mut self, ui: &mut egui::Ui, selected: Option<i64>) -> Option<i64> {
        let mut open = None;
        let r = &self.report;
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("{} 件 / 読み飛ばし {} 件",r.rows.len(),r.skipped));
            if self.mode == Mode::Timeline {
                if ui.add_enabled(selected.is_some(),egui::Button::new("選択した通信と前後の関連のみ")).clicked() { self.related = selected; }
                if ui.button("全件").clicked() { self.related = None; }
            }
            if !r.groups.is_empty() {
                ui.strong(format!("{} グループ",r.groups.len()));
                ui.selectable_value(&mut self.group,None,"すべて");
            }
            ui.weak("行を選択すると通信の構造を表示");
        });
        if !r.groups.is_empty() {
            let groups: Vec<_> = r.groups.iter().collect();
            egui::ScrollArea::vertical().id_salt("groups").max_height(150.).show_rows(ui,21.,groups.len(),|ui,range| {
                for i in range {
                    let (key, members) = groups[i];
                    let first = &r.rows[members[0]];
                    if ui.add(egui::Button::selectable(self.group.as_ref()==Some(key),
                        format!("{} 件   {}    代表 {}",members.len(), key, first.label)).truncate()).clicked() {
                        self.group = Some(key.clone());
                    }
                }
            });
            ui.separator();
        }
        let indices = (self.group.is_some() || self.related.is_some()).then(|| self.indices());
        egui::ScrollArea::vertical().id_salt(("reports",&self.title,&self.group)).show_rows(ui,24.,indices.as_ref().map_or(r.rows.len(), |v| v.len()),|ui,range| {
            for i in range {
                let row = &r.rows[indices.as_ref().map_or(i, |v| v[i])];
                ui.horizontal(|ui| {
                    if self.mode == Mode::Timeline {
                        let (rect,_) = ui.allocate_exact_size(egui::vec2(200.,14.),egui::Sense::hover());
                        ui.painter().rect_filled(rect,2.,ui.visuals().faint_bg_color);
                        let x = rect.left() + 198.*row.at.saturating_sub(r.start) as f32 / r.span;
                        let w = (198.*row.duration as f32 / r.span).max(2.);
                        ui.painter().rect_filled(egui::Rect::from_min_size(egui::pos2(x,rect.top()),egui::vec2(w,14.)),2.,ui.visuals().hyperlink_color);
                        ui.monospace(format!("{:.1} ms",row.duration as f64/1000.));
                    }
                    let text = format!("{}   {}",row.info,row.label);
                    if ui.add(egui::Button::selectable(selected==Some(row.id), &text).truncate()).on_hover_text(&text).clicked() {
                        open = Some(row.id);
                    }
                });
            }
        });
        open
    }
}

#[test]
fn recorded_reports_use_only_selected_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reports.pxproj");
    super::smoke_tests::recorded_project(&path);
    let project = px_store::Project::open(&path,None).unwrap();
    let reader = project.reader().unwrap();
    let stop = AtomicBool::new(false);
    let mut q = search::Query::default();
    q.input = "alice OR pong".into();
    let report = traffic::scan(&reader,&[1,2,3],Mode::Search,0,Some(q.compile().unwrap()),&stop).unwrap();
    assert_eq!(report.rows.iter().map(|row| row.id).collect::<Vec<_>>(),[2,3]);
    q.fields[6] = false;
    let report = traffic::scan(&reader,&[1,3],Mode::Search,0,Some(q.compile().unwrap()),&stop).unwrap();
    assert!(report.rows.is_empty());
    let report = traffic::scan(&reader,&[1,2,3],Mode::Groups,3,None,&stop).unwrap();
    assert_eq!(report.groups["200"],[0,1]);
    assert_eq!(report.groups["101"],[2]);
    stop.store(true, Ordering::Relaxed);
    assert!(traffic::scan(&reader,&[1],Mode::Timeline,0,None,&stop).is_err());
    drop(reader);
    project.close();
}

#[test]
fn cookie_history_groups_by_host_and_name_without_showing_values() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("cookies.pxproj");
    {
        let project = px_store::Project::create(&path, None).unwrap();
        let sink = project.sink();
        let mut f = super::smoke_tests::flow("shop.test", "/x", 200, "HTTP/1.1 200 OK\r\nSet-Cookie: sid=serververy; Path=/; HttpOnly\r\n\r\n", b"");
        f.req_head = b"GET /x HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=clientvalue; lang=japanese\r\n\r\n".to_vec();
        sink.submit(f);
        drop(sink);
        project.close();
    }
    let project = px_store::Project::open(&path, None).unwrap();
    let reader = project.reader().unwrap();
    let stop = AtomicBool::new(false);
    let report = traffic::scan(&reader, &[1], Mode::Cookies, 0, None, &stop).unwrap();
    // 同じ名前の送信（Cookie）と受信（Set-Cookie）は同じグループにまとまる
    assert_eq!(report.groups["shop.test / sid"].len(), 2);
    assert_eq!(report.groups["shop.test / lang"].len(), 1);
    // 値は平文で出さず、識別子（ハッシュ）だけを出す
    assert!(report.rows.iter().all(|r| !r.info.contains("clientvalue") && !r.info.contains("serververy") && !r.info.contains("japanese")));
    assert!(report.rows.iter().all(|r| r.info.contains("値の識別子")));
    drop(reader);
    project.close();
}

#[test]
fn script_api_lists_paths_that_were_never_requested() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("script.pxproj");
    let project = px_store::Project::create(&path, None).unwrap();
    let sink = project.sink();
    let js = br#"fetch("/api/items/" + id); fetch("/api/orders/3"); fetch("/api/admin/users", { method: "POST" }); load("https://cdn.test/lib/x");"#;
    for (target, head, body) in [
        ("/app.js", "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\r\n", &js[..]),
        ("/again.js", "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\r\n", &js[..]),
        ("/api/orders/8", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", br#"{"next":"/api/hidden"}"#),
    ] {
        sink.submit(super::smoke_tests::flow("shop.test", target, 200, head, body));
    }
    drop(sink);
    project.close();
    let project = px_store::Project::open(&path, None).unwrap();
    let reader = project.reader().unwrap();
    let report = traffic::scan(&reader, &[1, 2, 3], Mode::ScriptApi, 0, None, &AtomicBool::new(false)).unwrap();
    let labels = |key: &str| report.groups[key].iter().map(|&i| report.rows[i].label.split("shop.test").last().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(labels("記録あり"), ["/api/orders/3"]);
    assert_eq!(labels("記録なし"), ["/api/items/", "/api/admin/users"]);
    assert_eq!(report.rows.len(), 3, "同じ記述は 1 回だけ出し、JSON と外部のホストは対象外");
    drop(reader);
    project.close();
}
