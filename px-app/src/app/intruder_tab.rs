//! Intruder: 置換位置、ペイロード、送信設定と結果。案件ごとに intruder.json へ保存する。

use std::ops::Range;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_proxy::Origin;
use px_proxy::intruder::{AttackPlan, AttackResult, AttackType, MAX_CONCURRENCY, positions, request_count};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::detail::show_keeping_selection;
use super::split;
use super::style::{RED, status_color};
use super::{PxApp, Tab};
use crate::{codec, params};

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct PayloadSet {
    text: String,
    include_empty: bool,
    url_encode: bool,
    /// `#` で始まる行（前後の空白は無視）と空白だけの行を送らない
    skip_comments: bool,
}

impl PayloadSet {
    /// 実際に送る行。`skip_comments` が true なら、コメント行と空行を除く。
    fn lines(&self) -> impl Iterator<Item = &str> {
        self.text.lines().filter(move |line| {
            if !self.skip_comments {
                return true;
            }
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        })
    }

    fn values(&self) -> Vec<String> {
        let mut values: Vec<String> = self
            .lines()
            .map(|s| {
                if self.url_encode {
                    codec::url_encode(s.as_bytes(), false)
                } else {
                    s.to_string()
                }
            })
            .collect();
        if self.include_empty && !values.iter().any(String::is_empty) {
            values.push(String::new());
        }
        values
    }

    fn len(&self) -> usize {
        let n = self.lines().count();
        n + usize::from(self.include_empty && !self.lines().any(str::is_empty))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct Config {
    origin: String,
    text: String,
    binary_body: Option<Vec<u8>>,
    kind: AttackType,
    sets: Vec<PayloadSet>,
    concurrency: usize,
    interval_ms: u64,
    fix_content_length: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            origin: "https://example.com".into(),
            text: "GET /?q=§value§ HTTP/1.1\nHost: example.com\n\n".into(),
            binary_body: None,
            kind: AttackType::Sniper,
            sets: vec![PayloadSet::default()],
            concurrency: 1,
            interval_ms: 0,
            fix_content_length: true,
        }
    }
}

impl Config {
    fn required_sets(&self) -> usize {
        if self.kind.separate_sets() {
            positions(&self.text).map_or(1, |p| p.len().max(1))
        } else {
            1
        }
    }

    fn count(&self) -> Result<usize, String> {
        if Origin::parse(&self.origin).is_none() {
            return Err("宛先は https://host:port の形で指定してください".into());
        }
        let n = positions(&self.text)?.len();
        let lengths: Vec<_> = self.sets.iter().take(self.required_sets()).map(PayloadSet::len).collect();
        request_count(self.kind, n, &lengths)
    }

    fn plan(&self) -> Result<AttackPlan, String> {
        let origin = Origin::parse(&self.origin).ok_or("宛先は https://host:port の形で指定してください")?;
        self.count()?;
        let sets = self.sets.iter().take(self.required_sets()).map(PayloadSet::values).collect();
        AttackPlan::new(
            origin,
            self.text.clone(),
            self.binary_body.clone(),
            sets,
            self.kind,
            self.fix_content_length,
        )
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct SavedIntruder {
    config: Config,
    results: Vec<AttackResult>,
    total: usize,
    /// 実行中に終了した場合も、再起動後は再送しない。
    interrupted: bool,
}

impl SavedIntruder {
    /// 保存が要るかを調べるための要約。結果は追加か全件の入れ替えしかしないので、件数だけを見る
    /// （最大 10 万件の結果を、調べるたびに JSON にしない）。
    fn fingerprint(&self) -> String {
        serde_json::to_string(&(&self.config, self.results.len(), self.total, self.interrupted)).unwrap_or_default()
    }
}

/// 設定の変更を保存しに行く間隔
const SAVE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Section {
    #[default]
    Positions,
    Payloads,
    Results,
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Sort {
    #[default]
    Number,
    Status,
    Length,
    Duration,
}

struct Running {
    cancel: watch::Sender<bool>,
    results: Receiver<AttackResult>,
    handle: JoinHandle<Result<(), String>>,
}

#[derive(Default)]
pub(super) struct Intruder {
    data: SavedIntruder,
    section: Section,
    selected_set: usize,
    running: Option<Running>,
    error: Option<String>,
    /// 最後に保存した内容の `SavedIntruder::fingerprint`
    saved: Option<String>,
    save_checked: Option<Instant>,
    filter: String,
    errors_only: bool,
    sort: Sort,
    descending: bool,
    order: Vec<usize>,
    order_dirty: bool,
    selected_number: Option<usize>,
    selected_flow: Option<i64>,
}

impl Intruder {
    pub(super) fn show_results(&self) -> bool {
        self.section == Section::Results
    }

    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    fn update_order(&mut self) {
        if !self.order_dirty {
            return;
        }
        let query = self.filter.to_lowercase();
        let rows = &self.data.results;
        self.order = (0..rows.len())
            .filter(|&i| {
                let r = &rows[i];
                (!self.errors_only || r.error.is_some())
                    && (query.is_empty()
                        || payload_label(r).to_lowercase().contains(&query)
                        || r.status.is_some_and(|s| s.to_string().contains(&query))
                        || r.error.as_ref().is_some_and(|e| e.to_lowercase().contains(&query)))
            })
            .collect();
        self.order.sort_by(|&a, &b| {
            let (a, b) = (&rows[a], &rows[b]);
            let order = match self.sort {
                Sort::Number => a.number.cmp(&b.number),
                Sort::Status => a.status.cmp(&b.status),
                Sort::Length => a.response_len.cmp(&b.response_len),
                Sort::Duration => a.duration_us.cmp(&b.duration_us),
            }
            .then(a.number.cmp(&b.number));
            if self.descending { order.reverse() } else { order }
        });
        self.order_dirty = false;
    }
}

fn payload_label(result: &AttackResult) -> String {
    result
        .payloads
        .iter()
        .map(|(p, value)| format!("{p}: {value}"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// 文字位置を UTF-8 のバイト範囲へ変換してから囲む。既存のマーカーとの入れ子は作らない。
fn mark_selection(text: &mut String, chars: Range<usize>) -> Result<(), String> {
    let start = text.char_indices().nth(chars.start).map_or(text.len(), |(i, _)| i);
    let end = text.char_indices().nth(chars.end).map_or(text.len(), |(i, _)| i);
    let range = start..end;
    if positions(text)?
        .iter()
        .any(|p| p.start < range.end && range.start < p.end || p.start < start && start < p.end)
    {
        return Err("既存の置換位置には重ねられません。先に § をクリアしてください".into());
    }
    text.insert(end, '§');
    text.insert(start, '§');
    Ok(())
}

fn auto_positions(text: &mut String) {
    *text = text.replace('§', "");
    let parsed = params::Params::parse(text);
    let ranges: Vec<_> = parsed
        .groups
        .iter()
        .flat_map(|g| &g.params)
        .filter_map(|p| p.value.clone())
        .collect();
    for range in ranges.into_iter().rev() {
        text.insert(range.end, '§');
        text.insert(range.start, '§');
    }
}

impl PxApp {
    pub(super) fn open_in_intruder(&mut self, origin: Origin, text: String, binary_body: Option<Vec<u8>>) {
        if self.intruder.running() {
            self.status = "Intruder は実行中です。中止してからリクエストを変更してください".into();
            self.tab = Tab::Intruder;
            return;
        }
        let c = &mut self.intruder.data.config;
        c.origin = origin.to_string();
        c.text = text;
        c.binary_body = binary_body;
        auto_positions(&mut c.text);
        self.intruder.section = Section::Positions;
        self.intruder.error = None;
        self.tab = Tab::Intruder;
        self.status = "Intruder に送りました。置換位置とペイロードを設定してください".into();
    }

    pub(super) fn send_to_intruder(&mut self, id: i64) {
        let Some(reader) = &self.reader else { return };
        match reader.detail(id) {
            Ok(Some(d)) if d.summary.source != px_store::FlowSource::Tunnel => {
                let origin = Origin {
                    https: d.summary.scheme == "https",
                    host: d.summary.host,
                    port: d.summary.port,
                };
                let head = String::from_utf8_lossy(&d.req_head).replace("\r\n", "\n");
                let (text, binary) = match String::from_utf8(d.req_body) {
                    Ok(body) => (head + &body, None),
                    Err(e) => (head, Some(e.into_bytes())),
                };
                self.open_in_intruder(origin, text, binary);
            }
            Ok(Some(_)) => self.status = "TLS パススルーの通信にはリクエストの記録がありません".into(),
            Ok(None) => self.status = "この通信は History から削除されています".into(),
            Err(e) => self.status = format!("詳細の読み込みに失敗: {e}"),
        }
    }

    fn start_intruder(&mut self) {
        if self.intruder.running() || self.project.is_none() {
            return;
        }
        let plan = match self.intruder.data.config.plan() {
            Ok(plan) => plan,
            Err(e) => {
                self.intruder.error = Some(e);
                return;
            }
        };
        let i = &mut self.intruder;
        i.data.total = plan.total();
        i.data.results.clear();
        i.data.interrupted = true;
        i.order_dirty = true;
        i.selected_number = None;
        i.selected_flow = None;
        i.error = None;
        i.section = Section::Results;
        let (tx, results) = channel();
        let (cancel, cancel_rx) = watch::channel(false);
        let (ctx, repaint) = (self.ctx.clone(), self.egui_ctx.clone());
        let concurrency = i.data.config.concurrency;
        let interval = Duration::from_millis(i.data.config.interval_ms.min(60_000));
        let handle = self.rt.spawn(async move {
            let result = plan
                .run(ctx, concurrency, interval, cancel_rx, |r| {
                    let _ = tx.send(r);
                    repaint.request_repaint();
                })
                .await;
            repaint.request_repaint();
            result
        });
        i.running = Some(Running { cancel, results, handle });
        // 前回の結果を消したことと、実行中（interrupted）であることを残しておく
        self.save_intruder(true);
        self.forget_detail_images();
        self.detail = None;
        self.selected = None;
        self.status = format!("Intruder: {} 件の送信を開始しました", self.intruder.data.total);
    }

    pub(super) fn poll_intruder(&mut self) {
        let i = &mut self.intruder;
        if let Some(run) = &i.running {
            // 大量の結果が届いても、1 フレームを占有し続けない。
            for result in run.results.try_iter().take(1000) {
                i.data.results.push(result);
                i.order_dirty = true;
            }
            if run.handle.is_finished() {
                let run = i.running.take().expect("checked above");
                i.data.results.extend(run.results.try_iter());
                i.order_dirty = true;
                i.data.interrupted = *run.cancel.borrow() || i.data.results.len() < i.data.total;
                if let Err(e) = self.rt.block_on(run.handle).unwrap_or_else(|e| Err(e.to_string())) {
                    i.error = Some(e);
                    i.data.interrupted = true;
                }
                self.status = format!(
                    "Intruder: {}（{} / {} 件）",
                    if i.data.interrupted { "中止" } else { "完了" },
                    i.data.results.len(),
                    i.data.total
                );
                self.save_intruder(true);
            } else {
                self.egui_ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
        // 他のタブで別の通信を選んでいたら、結果で選んだ通信の表示に戻す
        if self.tab == Tab::Intruder && self.intruder.show_results() && self.selected != self.intruder.selected_flow {
            self.forget_detail_images();
            self.detail = None;
            self.selected = None;
            if let Some(id) = self.intruder.selected_flow {
                self.select(id);
            }
        }
        self.save_intruder(false);
    }

    /// 子タスクの終了を待ってから sink を付け替え、別の案件へ記録されるのを防ぐ。
    pub(super) fn clear_intruder(&mut self) {
        if let Some(run) = self.intruder.running.take() {
            let _ = run.cancel.send(true);
            let _ = self.rt.block_on(run.handle);
            self.intruder.data.results.extend(run.results.try_iter());
            self.intruder.data.interrupted = true;
        }
        self.save_intruder(true);
        self.intruder = Intruder::default();
    }

    pub(super) fn load_intruder(&mut self) {
        let Some(project) = &self.project else { return };
        match std::fs::read_to_string(project.intruder_path()) {
            Ok(text) => match serde_json::from_str::<SavedIntruder>(&text) {
                Ok(mut data) => {
                    data.config.concurrency = data.config.concurrency.clamp(1, MAX_CONCURRENCY);
                    data.config.interval_ms = data.config.interval_ms.min(60_000);
                    if data.config.sets.is_empty() {
                        data.config.sets.push(PayloadSet::default());
                    }
                    self.intruder.section = if data.results.is_empty() {
                        Section::Positions
                    } else {
                        Section::Results
                    };
                    self.intruder.data = data;
                    self.intruder.order_dirty = true;
                }
                Err(e) => self.status = format!("intruder.json を読めませんでした: {e}"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.status = format!("intruder.json を読めませんでした: {e}"),
        }
        self.intruder.saved = Some(self.intruder.data.fingerprint());
    }

    /// 内容が変わっていれば案件フォルダに保存する。`force` でなければ、実行中は保存せず（終わったときに保存する）、
    /// 一定の間隔でだけ調べる。
    pub(super) fn save_intruder(&mut self, force: bool) {
        let Some(project) = &self.project else { return };
        let i = &mut self.intruder;
        if !force && (i.running.is_some() || i.save_checked.is_some_and(|t| t.elapsed() < SAVE_INTERVAL)) {
            return;
        }
        i.save_checked = Some(Instant::now());
        let fingerprint = i.data.fingerprint();
        if i.saved.as_deref() == Some(fingerprint.as_str()) {
            return;
        }
        let Ok(json) = serde_json::to_string(&i.data) else { return };
        let path = project.intruder_path();
        // 一時ファイルに書いてから置き換え、途中で落ちても壊れたファイルを残さない
        let tmp = path.with_extension("json.tmp");
        match std::fs::write(&tmp, &json).and_then(|()| std::fs::rename(&tmp, &path)) {
            Ok(()) => i.saved = Some(fingerprint),
            Err(e) => self.status = format!("Intruder を保存できませんでした: {e}"),
        }
    }

    pub(super) fn intruder_tab(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        let i = &mut self.intruder;
        let running = i.running();
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut i.section, Section::Positions, "置換位置");
            ui.selectable_value(&mut i.section, Section::Payloads, "ペイロード");
            ui.selectable_value(&mut i.section, Section::Results, "結果");
            ui.separator();
            if let Some(run) = &i.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
            } else {
                start = ui.button("▶ 開始").clicked();
            }
            if i.data.total > 0 {
                let state = if running {
                    "送信中"
                } else if i.data.interrupted {
                    "中止"
                } else {
                    "完了"
                };
                ui.label(format!("{state}  {} / {} 件", i.data.results.len(), i.data.total));
            }
        });
        if let Some(e) = &i.error {
            ui.colored_label(RED, e);
        }
        ui.separator();
        match i.section {
            Section::Positions | Section::Payloads => {
                ui.add_enabled_ui(!running, |ui| {
                    let c = &mut i.data.config;
                    ui.horizontal_wrapped(|ui| {
                        ui.label("宛先");
                        ui.add(egui::TextEdit::singleline(&mut c.origin).desired_width(280.0));
                        egui::ComboBox::from_id_salt("intruder_kind")
                            .selected_text(c.kind.label())
                            .show_ui(ui, |ui| {
                                for kind in AttackType::ALL {
                                    ui.selectable_value(&mut c.kind, kind, kind.label());
                                }
                            });
                        ui.label("並列数");
                        ui.add(egui::DragValue::new(&mut c.concurrency).range(1..=MAX_CONCURRENCY));
                        ui.label("送信間隔 (ms)");
                        ui.add(egui::DragValue::new(&mut c.interval_ms).range(0..=60_000));
                        ui.checkbox(&mut c.fix_content_length, "Content-Length を自動更新");
                    });
                    let explanation = match c.kind {
                        AttackType::Sniper => "1 つの位置ずつ置換します。残りの位置は元の値のまま送ります。",
                        AttackType::BatteringRam => "すべての位置を、共通のペイロードで同時に置換します。",
                        AttackType::Pitchfork => "位置ごとのリストを同じ行番号で組み合わせます。最短のリストまで送ります。",
                        AttackType::ClusterBomb => "位置ごとのリストの、すべての組み合わせを送ります。",
                    };
                    ui.label(RichText::new(explanation).weak());
                    match c.count() {
                        Ok(n) => {
                            ui.label(format!(
                                "置換位置: {}  /  送信予定: {n} 件",
                                positions(&c.text).map_or(0, |p| p.len())
                            ));
                        }
                        Err(e) => {
                            ui.label(RichText::new(e).weak());
                        }
                    }
                    if i.section == Section::Positions {
                        positions_ui(ui, c, &mut i.error);
                    } else {
                        payloads_ui(ui, c, &mut i.selected_set, &mut i.error);
                    }
                });
            }
            Section::Results => self.intruder_results(ui),
        }
        if start {
            self.start_intruder();
        }
    }

    fn intruder_results(&mut self, ui: &mut egui::Ui) {
        let i = &mut self.intruder;
        i.update_order();
        let mut copy = false;
        let mut har = false;
        ui.horizontal_wrapped(|ui| {
            i.order_dirty |= ui
                .add(
                    egui::TextEdit::singleline(&mut i.filter)
                        .hint_text("ペイロード・Status・エラーで絞り込み")
                        .desired_width(290.0),
                )
                .changed();
            i.order_dirty |= ui.checkbox(&mut i.errors_only, "通信エラーのみ").changed();
            ui.label(format!("{} 件", i.order.len()));
            copy = ui.button("表をコピー").clicked();
            har = ui.button("HAR に保存…").clicked();
        });
        if copy {
            let mut text = "#\tPayload\tStatus\tLength\tms\tError\n".to_string();
            for &index in &i.order {
                let r = &i.data.results[index];
                let clean = |s: String| s.replace('\t', "\\t").replace('\r', "\\r").replace('\n', "\\n");
                text.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\n",
                    r.number,
                    clean(payload_label(r)),
                    r.status.map_or(String::new(), |s| s.to_string()),
                    r.response_len,
                    r.duration_us / 1000,
                    clean(r.error.clone().unwrap_or_default())
                ));
            }
            ui.ctx().copy_text(text);
        }
        let mut clicked = None;
        let mut repeater = None;
        let mut comparer = None;
        let mut history = None;
        ui.style_mut().interaction.selectable_labels = false;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        TableBuilder::new(ui)
            .id_salt("intruder_results")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(60.0))
            .column(Column::initial(320.0).clip(true))
            .column(Column::exact(64.0))
            .column(Column::exact(88.0))
            .column(Column::exact(80.0))
            .column(Column::remainder().at_least(100.0).clip(true))
            .header(row_h, |mut header| {
                for (name, sort) in [
                    ("#", Some(Sort::Number)),
                    ("Payload", None),
                    ("Status", Some(Sort::Status)),
                    ("Length", Some(Sort::Length)),
                    ("ms", Some(Sort::Duration)),
                    ("Error", None),
                ] {
                    header.col(|ui| {
                        if let Some(sort) = sort {
                            let arrow = if i.sort == sort {
                                if i.descending { " ▼" } else { " ▲" }
                            } else {
                                ""
                            };
                            if ui.button(format!("{name}{arrow}")).clicked() {
                                i.descending = i.sort == sort && !i.descending;
                                i.sort = sort;
                                i.order_dirty = true;
                            }
                        } else {
                            ui.strong(name);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, i.order.len(), |mut row| {
                    let r = &i.data.results[i.order[row.index()]];
                    row.set_selected(i.selected_number == Some(r.number));
                    row.col(|ui| {
                        ui.label(r.number.to_string());
                    });
                    row.col(|ui| {
                        let label = payload_label(r);
                        ui.add(egui::Label::new(&label).truncate()).on_hover_text(label);
                    });
                    row.col(|ui| {
                        match r.status {
                            Some(code) => ui.label(RichText::new(code.to_string()).color(status_color(code))),
                            None => ui.label(RichText::new("ERR").color(RED)),
                        };
                    });
                    row.col(|ui| {
                        ui.label(r.response_len.to_string());
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}", r.duration_us as f64 / 1000.0));
                    });
                    row.col(|ui| {
                        if let Some(e) = &r.error {
                            ui.add(egui::Label::new(RichText::new(e).color(RED)).truncate()).on_hover_text(e);
                        }
                    });
                    let response = row.response();
                    if response.clicked() {
                        clicked = Some((r.number, r.flow_id));
                    }
                    response.context_menu(|ui| {
                        if let Some(id) = r.flow_id {
                            if ui.button("Repeater に送る").clicked() {
                                repeater = Some(id);
                            }
                            if ui.button("Comparer に送る").clicked() {
                                comparer = Some(id);
                            }
                            if ui.button("History で表示").clicked() {
                                history = Some(id);
                            }
                        }
                    });
                });
            });
        if let Some((number, id)) = clicked {
            i.selected_number = Some(number);
            i.selected_flow = id;
            self.forget_detail_images();
            self.detail = None;
            self.selected = None;
            if let Some(id) = id {
                self.select(id);
            }
        }
        if let Some(id) = repeater {
            self.send_to_repeater(id);
        }
        if let Some(id) = comparer {
            self.send_to_comparer(id);
        }
        if let Some(id) = history {
            self.tab = Tab::History;
            self.select(id);
        }
        if har {
            let ids = self
                .intruder
                .order
                .iter()
                .filter_map(|&n| self.intruder.data.results[n].flow_id)
                .collect();
            self.menu_export_har(ids);
        }
    }
}

fn positions_ui(ui: &mut egui::Ui, c: &mut Config, error: &mut Option<String>) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("選択範囲を § で囲む").clicked() {
            let id = egui::Id::new(("text_edit", "intruder_request"));
            let range = egui::text_edit::TextEditState::load(ui.ctx(), id).and_then(|s| s.cursor.char_range());
            if let Some(range) = range {
                let r = range.as_sorted_char_range();
                *error = mark_selection(&mut c.text, r.start.0..r.end.0).err();
            } else {
                *error = Some("Request 内で置換する範囲を選択してください".into());
            }
        }
        if ui
            .button("パラメータを自動指定")
            .on_hover_text("Query・Cookie・form の値をすべて囲みます")
            .clicked()
        {
            auto_positions(&mut c.text);
        }
        if ui.button("§ をクリア").clicked() {
            c.text = c.text.replace('§', "");
        }
        ui.label(RichText::new("例: id=§123§。空の位置は §§").weak());
    });
    if let Some(body) = &c.binary_body {
        ui.label(format!("Body はバイナリ（{} bytes）。そのまま送信します", body.len()));
    }
    egui::ScrollArea::both()
        .id_salt("intruder_request_scroll")
        .auto_shrink(false)
        .show(ui, |ui| {
            let edit = egui::TextEdit::multiline(&mut c.text)
                .font(egui::TextStyle::Monospace)
                .code_editor()
                .desired_width(f32::INFINITY)
                .desired_rows(30);
            show_keeping_selection(ui, "intruder_request", edit);
        });
}

fn payloads_ui(ui: &mut egui::Ui, c: &mut Config, selected: &mut usize, error: &mut Option<String>) {
    let required = c.required_sets();
    c.sets.resize_with(required.max(c.sets.len()), PayloadSet::default);
    *selected = (*selected).min(required - 1);
    split::columns(ui, "intruder_payloads", |cols| {
        cols[0].strong("ペイロードセット");
        egui::ScrollArea::vertical().id_salt("intruder_sets").show(&mut cols[0], |ui| {
            for n in 0..required {
                let label = if c.kind.separate_sets() {
                    format!("位置 {}（{} 件）", n + 1, c.sets[n].len())
                } else {
                    format!("共通リスト（{} 件）", c.sets[n].len())
                };
                ui.selectable_value(selected, n, label);
            }
        });
        let ui = &mut cols[1];
        let set = &mut c.sets[*selected];
        ui.horizontal_wrapped(|ui| {
            ui.strong("1 行に 1 ペイロード");
            if ui.button("ファイルを読み込む…").clicked()
                && let Some(path) = rfd::FileDialog::new().set_title("UTF-8 のペイロードリスト").pick_file()
            {
                match std::fs::read_to_string(path) {
                    Ok(text) => {
                        set.text = text.replace("\r\n", "\n");
                        *error = None;
                    }
                    Err(e) => *error = Some(format!("ペイロードを読み込めません: {e}")),
                }
            }
            if ui.button("クリア").clicked() {
                set.text.clear();
            }
        });
        ui.checkbox(&mut set.include_empty, "空の値を含める");
        ui.checkbox(&mut set.url_encode, "挿入前に URL エンコードする");
        ui.checkbox(&mut set.skip_comments, "# で始まる行と空行を無視する")
            .on_hover_text("チェックリストなどのコメント・区切りの空行を送りません（前後の空白は無視して判定）");
        let hint = if set.skip_comments {
            "# で始まる行と空行は送りません。末尾の改行は件数に含めません。"
        } else {
            "空行は空の値として扱います。末尾の改行は件数に含めません。"
        };
        ui.label(RichText::new(hint).weak());
        egui::ScrollArea::both()
            .id_salt(("intruder_payload_values", *selected))
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut set.text)
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(25),
                );
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatically_marks_values_and_keeps_request_bytes() {
        let original =
            "POST /?q=あ&q= HTTP/1.1\nHost: x\nCookie: sid=abc; t=z\nContent-Type: application/x-www-form-urlencoded\n\na=1&b=hello+world";
        let mut text = original.to_string();
        auto_positions(&mut text);
        assert_eq!(positions(&text).unwrap().len(), 6);
        assert!(text.contains("q=§あ§&q=§§"));
        assert!(text.contains("sid=§abc§; t=§z§"));
        assert!(text.contains("a=§1§&b=§hello+world§"));
        auto_positions(&mut text);
        assert_eq!(text.replace('§', ""), original);
    }

    #[test]
    fn skip_comments_drops_comment_and_blank_lines() {
        let text = "# section\n/.env\n\n  # indented\n/config\n   \n".to_string();
        let plain = PayloadSet { text: text.clone(), ..Default::default() };
        // 既定ではコメント行・空行もそのまま
        assert_eq!(plain.values(), ["# section", "/.env", "", "  # indented", "/config", "   "]);
        assert_eq!(plain.len(), 6);

        let skip = PayloadSet { text, skip_comments: true, ..Default::default() };
        assert_eq!(skip.values(), ["/.env", "/config"]);
        assert_eq!(skip.len(), 2);

        // 空の値を含める場合は 1 件だけ足す
        let skip_empty = PayloadSet { skip_comments: true, include_empty: true, ..skip };
        assert_eq!(skip_empty.values(), ["/.env", "/config", ""]);
        assert_eq!(skip_empty.len(), 3);
    }

    #[test]
    fn selection_handles_unicode_and_rejects_overlapping_markers() {
        let mut text = "あいう".to_string();
        mark_selection(&mut text, 1..2).unwrap();
        assert_eq!(text, "あ§い§う");
        assert!(mark_selection(&mut text, 2..3).is_err());
        mark_selection(&mut text, 5..5).unwrap();
        assert_eq!(text, "あ§い§う§§");
    }

    #[test]
    fn payload_lines_encoding_and_saved_results_round_trip() {
        let set = PayloadSet {
            text: "a b\r\n\nあ\n".into(),
            url_encode: true,
            include_empty: true,
            ..Default::default()
        };
        assert_eq!(set.values(), ["a%20b", "", "%E3%81%82"]);
        assert_eq!(set.len(), 3);
        let saved = SavedIntruder {
            config: Config {
                binary_body: Some(vec![0, 255]),
                sets: vec![set],
                ..Config::default()
            },
            results: vec![AttackResult {
                number: 1,
                payloads: vec![(1, "a b".into())],
                flow_id: Some(10),
                status: Some(200),
                duration_us: 1200,
                response_len: 42,
                error: None,
            }],
            total: 3,
            interrupted: true,
        };
        let json = serde_json::to_string(&saved).unwrap();
        let back: SavedIntruder = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
        assert_eq!(back.config.count().unwrap(), 3);
    }
}
