//! Intruder: 置換位置、ペイロード、送信設定と結果。案件ごとに intruder.json へ保存する。

mod editor;
mod history;
mod results;

use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use egui::RichText;
use px_proxy::Origin;
use px_proxy::intruder::{AttackPlan, AttackResult, AttackType, BASELINE_REQUESTS, MAX_CONCURRENCY, payload_positions, request_count};
use px_proxy::response_analysis::ResponseRules;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use editor::{analysis_editor, mark_parameter_values, payload_editor, position_editor};
use super::style::RED;
use super::{PxApp, Tab};
use crate::text_codec;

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
                    text_codec::url_encode(s.as_bytes(), false)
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
struct IntruderConfig {
    origin: String,
    text: String,
    binary_body: Option<Vec<u8>>,
    kind: AttackType,
    sets: Vec<PayloadSet>,
    concurrency: usize,
    interval_ms: u64,
    fix_content_length: bool,
    /// 応答から探す文字列と、抜き出す値
    rules: ResponseRules,
    /// 最初に元のリクエストを送り、応答を比べる基準にする
    send_baseline: bool,
}

impl Default for IntruderConfig {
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
            rules: ResponseRules::default(),
            send_baseline: true,
        }
    }
}

impl IntruderConfig {
    fn required_sets(&self) -> usize {
        if self.kind.separate_sets() {
            payload_positions(&self.text).map_or(1, |p| p.len().max(1))
        } else {
            1
        }
    }

    fn count(&self) -> Result<usize, String> {
        if Origin::parse(&self.origin).is_none() {
            return Err("宛先は https://host:port の形で指定してください".into());
        }
        let n = payload_positions(&self.text)?.len();
        let lengths: Vec<_> = self.sets.iter().take(self.required_sets()).map(PayloadSet::len).collect();
        request_count(self.kind, n, &lengths)
    }

    fn plan(&self) -> Result<AttackPlan, String> {
        let origin = Origin::parse(&self.origin).ok_or("宛先は https://host:port の形で指定してください")?;
        self.count()?;
        let analyzer = self.rules.compile()?;
        let sets = self.sets.iter().take(self.required_sets()).map(PayloadSet::values).collect();
        AttackPlan::new(
            origin,
            self.text.clone(),
            self.binary_body.clone(),
            sets,
            self.kind,
            self.fix_content_length,
        )
        .map(|plan| plan.with_analysis(analyzer, self.send_baseline))
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct SavedIntruder {
    config: IntruderConfig,
    /// 元のリクエストの結果（番号 0）
    baseline: Option<AttackResult>,
    recovered: bool,
    results: Vec<AttackResult>,
    total: usize,
    /// 実行中に終了した場合も、再起動後は再送しない。
    interrupted: bool,
}

impl SavedIntruder {
    fn add(&mut self, result: AttackResult) {
        if result.number == 0 {
            self.baseline = Some(result);
        } else {
            self.results.push(result);
        }
    }

    /// 保存が要るかを調べるための要約。結果は追加か全件の入れ替えしかしないので、件数だけを見る
    /// （最大 10 万件の結果を、調べるたびに JSON にしない）。
    fn fingerprint(&self) -> String {
        serde_json::to_string(&(&self.config, self.baseline.is_some(), self.results.len(), self.total, self.interrupted)).unwrap_or_default()
    }
}

/// 設定の変更を保存しに行く間隔
const SAVE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum IntruderSection {
    #[default]
    Positions,
    Payloads,
    Analysis,
    Results,
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum ResultSort {
    #[default]
    Number,
    Status,
    Length,
    Duration,
    Similarity,
}

struct RunningBatch {
    cancel: watch::Sender<bool>,
    results: Receiver<AttackResult>,
    handle: JoinHandle<Result<(), String>>,
}

#[derive(Default)]
pub(super) struct IntruderState {
    data: SavedIntruder,
    history: history::History,
    confirm_start: bool,
    section: IntruderSection,
    selected_set: usize,
    running: Option<RunningBatch>,
    error: Option<String>,
    /// 最後に保存した内容の `SavedIntruder::fingerprint`
    saved: Option<String>,
    save_checked: Option<Instant>,
    filter: String,
    errors_only: bool,
    review_only: bool,
    sort: ResultSort,
    descending: bool,
    order: Vec<usize>,
    order_dirty: bool,
    selected_number: Option<usize>,
    selected_flow: Option<i64>,
}

impl IntruderState {
    pub(super) fn show_results(&self) -> bool {
        self.section == IntruderSection::Results
    }

    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }
}

impl PxApp {
    pub(super) fn open_in_intruder(&mut self, origin: Origin, text: String, binary_body: Option<Vec<u8>>) {
        if self.intruder.running() {
            self.status_message = "連続送信は実行中です。中止してからリクエストを変更してください".into();
            self.tab = Tab::Intruder;
            return;
        }
        let config = &mut self.intruder.data.config;
        config.origin = origin.to_string();
        config.text = text;
        config.binary_body = binary_body;
        mark_parameter_values(&mut config.text);
        self.intruder.section = IntruderSection::Positions;
        self.intruder.error = None;
        self.tab = Tab::Intruder;
        self.status_message = "連続送信タブで開きました。置換位置とペイロードを設定してください".into();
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
                let (text, binary) = super::editor_text::to_editor_text(&d.req_head, d.req_body);
                self.open_in_intruder(origin, text, binary);
            }
            Ok(Some(_)) => self.status_message = "TLS パススルーの通信にはリクエストの記録がありません".into(),
            Ok(None) => self.status_message = "この通信はログから削除されています".into(),
            Err(e) => self.status_message = format!("詳細の読み込みに失敗: {e}"),
        }
    }

    fn start_intruder(&mut self) {
        let Some(project) = &self.project else { return };
        if self.intruder.running() {
            return;
        }
        let plan = match self.intruder.data.config.plan() {
            Ok(plan) => plan,
            Err(e) => {
                self.intruder.error = Some(e);
                return;
            }
        };
        let dir = project.intruder_history_dir();
        if let Err(e) = self.intruder.preserve_results(&dir) {
            self.intruder.error = Some(format!("前回の結果を保存できないため開始しませんでした。{e}"));
            return;
        }
        self.proxy_ctx.allow_relogin();
        let intruder = &mut self.intruder;
        intruder.data.total = plan.total();
        intruder.data.results.clear();
        intruder.data.recovered = false;
        intruder.saved = None;
        intruder.data.baseline = None;
        intruder.data.interrupted = true;
        intruder.order_dirty = true;
        intruder.selected_number = None;
        intruder.selected_flow = None;
        intruder.error = None;
        intruder.section = IntruderSection::Results;
        let (tx, results) = channel();
        let (cancel, cancel_rx) = watch::channel(false);
        let (ctx, repaint) = (self.proxy_ctx.clone(), self.egui_ctx.clone());
        let concurrency = intruder.data.config.concurrency;
        let interval = Duration::from_millis(intruder.data.config.interval_ms.min(60_000));
        let handle = self.runtime.spawn(async move {
            let result = plan
                .run(ctx, concurrency, interval, cancel_rx, |r| {
                    let _ = tx.send(r);
                    repaint.request_repaint();
                })
                .await;
            repaint.request_repaint();
            result
        });
        intruder.running = Some(RunningBatch { cancel, results, handle });
        // 前回分は履歴に保存済み。今回の中断状態を別に保存する。
        self.save_intruder(true);
        self.forget_detail_images();
        self.detail = None;
        self.selected_flow_id = None;
        self.status_message = format!("連続送信: {} 件の送信を開始しました", self.intruder.data.total);
    }

    pub(super) fn poll_intruder(&mut self) {
        let intruder = &mut self.intruder;
        if let Some(run) = &intruder.running {
            // 大量の結果が届いても、1 フレームを占有し続けない。
            for result in run.results.try_iter().take(1000) {
                intruder.data.add(result);
                intruder.order_dirty = true;
            }
            if run.handle.is_finished() {
                let run = intruder.running.take().expect("checked above");
                run.results.try_iter().for_each(|r| intruder.data.add(r));
                intruder.order_dirty = true;
                intruder.data.interrupted = *run.cancel.borrow() || intruder.data.results.len() < intruder.data.total;
                if let Err(e) = self.runtime.block_on(run.handle).unwrap_or_else(|e| Err(e.to_string())) {
                    intruder.error = Some(e);
                    intruder.data.interrupted = true;
                }
                self.status_message = format!(
                    "連続送信: {}（{} / {} 件）",
                    if intruder.data.interrupted { "中止" } else { "完了" },
                    intruder.data.results.len(),
                    intruder.data.total
                );
                self.save_intruder(true);
            } else {
                self.egui_ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
        // 他のタブで別の通信を選んでいたら、結果で選んだ通信の表示に戻す
        if self.tab == Tab::Intruder && self.intruder.show_results() && self.selected_flow_id != self.intruder.selected_flow {
            self.forget_detail_images();
            self.detail = None;
            self.selected_flow_id = None;
            if let Some(id) = self.intruder.selected_flow {
                self.select_flow(id);
            }
        }
        self.save_intruder(false);
    }

    /// 子タスクの終了を待ってから sink を付け替え、別の案件へ記録されるのを防ぐ。
    pub(super) fn clear_intruder(&mut self) {
        if let Some(run) = self.intruder.running.take() {
            let _ = run.cancel.send(true);
            let _ = self.runtime.block_on(run.handle);
            run.results.try_iter().for_each(|r| self.intruder.data.add(r));
            self.intruder.data.interrupted = true;
        }
        self.save_intruder(true);
        self.intruder = IntruderState::default();
    }

    pub(super) fn load_intruder(&mut self) {
        let Some(project) = &self.project else { return };
        self.intruder.history = history::History::default();
        if let Err(e) = self.intruder.history.refresh(&project.intruder_history_dir()) {
            self.intruder.error = Some(format!("履歴を読み込めませんでした。{e}"));
        }
        match std::fs::read_to_string(project.intruder_path()) {
            Ok(text) => match serde_json::from_str::<SavedIntruder>(&text) {
                Ok(mut data) => {
                    data.config.concurrency = data.config.concurrency.clamp(1, MAX_CONCURRENCY);
                    data.config.interval_ms = data.config.interval_ms.min(60_000);
                    if data.config.sets.is_empty() {
                        data.config.sets.push(PayloadSet::default());
                    }
                    self.intruder.section = if data.results.is_empty() {
                        IntruderSection::Positions
                    } else {
                        IntruderSection::Results
                    };
                    self.intruder.data = data;
                    self.intruder.order_dirty = true;
                }
                Err(e) => self.status_message = format!("intruder.json を読めませんでした: {e}"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.status_message = format!("intruder.json を読めませんでした: {e}"),
        }
        self.intruder.saved = Some(self.intruder.data.fingerprint());
    }

    /// 内容が変わっていれば案件フォルダに保存する。`force` でなければ、実行中は保存せず（終わったときに保存する）、
    /// 一定の間隔でだけ調べる。
    pub(super) fn save_intruder(&mut self, force: bool) {
        let Some(project) = &self.project else { return };
        let intruder = &mut self.intruder;
        if !force && (intruder.running.is_some() || intruder.save_checked.is_some_and(|t| t.elapsed() < SAVE_INTERVAL)) {
            return;
        }
        intruder.save_checked = Some(Instant::now());
        let fingerprint = intruder.data.fingerprint();
        if intruder.saved.as_deref() == Some(fingerprint.as_str()) {
            return;
        }
        let Ok(json) = serde_json::to_string(&intruder.data) else { return };
        let path = project.intruder_path();
        // 一時ファイルに書いてから置き換え、途中で落ちても壊れたファイルを残さない
        let tmp = path.with_extension("json.tmp");
        match std::fs::write(&tmp, &json).and_then(|()| std::fs::rename(&tmp, &path)) {
            Ok(()) => intruder.saved = Some(fingerprint),
            Err(e) => self.status_message = format!("連続送信を保存できませんでした: {e}"),
        }
    }

    pub(super) fn intruder_tab(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        let history_dir = self.project.as_ref().map(|p| p.intruder_history_dir());
        let intruder = &mut self.intruder;
        let running = intruder.running();
        if self.proxy_ctx.relogin_stopped() {
            ui.colored_label(RED, "セッション維持: ログインし直しても戻らないことが続いたため、再ログインを止めています（「診断対象 / ルール」タブで設定を確認してください）");
        }
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut intruder.section, IntruderSection::Positions, "置換位置");
            ui.selectable_value(&mut intruder.section, IntruderSection::Payloads, "ペイロード");
            ui.selectable_value(&mut intruder.section, IntruderSection::Analysis, "応答の判定");
            ui.selectable_value(&mut intruder.section, IntruderSection::Results, "結果");
            ui.separator();
            if let Some(run) = &intruder.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
            } else if ui.add_enabled(!intruder.show_results() || intruder.history.view.is_none(), egui::Button::new("▶ 開始"))
                .on_hover_text("実際に通信が発生します。中止しても送信済みの操作は取り消せません。")
                .on_disabled_hover_text("履歴を表示中です。「現在の結果に戻る」を選んでください")
                .clicked() {
                if intruder.data.results.is_empty() && intruder.data.baseline.is_none() {
                    start = true;
                } else {
                    intruder.confirm_start = true;
                }
            }
            if intruder.data.total > 0 {
                if intruder.history.view.is_some() { ui.label("現在の実行"); }
                let state = if running {
                    "送信中"
                } else if intruder.data.interrupted {
                    "中止"
                } else {
                    "完了"
                };
                ui.label(format!("{state}  {} / {} 件", intruder.data.results.len(), intruder.data.total));
            }
        });
        if intruder.confirm_start {
            let modal = egui::Modal::new(egui::Id::new("intruder_confirm_start")).show(ui.ctx(), |ui| {
                ui.heading("新しい連続送信を開始しますか？");
                ui.label(format!("現在の結果 {} 件と基準の記録は「実行履歴」に残ります。", intruder.data.results.len()));
                ui.horizontal(|ui| {
                    if ui.button("キャンセル").clicked() { intruder.confirm_start = false; }
                    if ui.button("履歴に保存して開始").clicked() {
                        intruder.confirm_start = false;
                        start = true;
                    }
                });
            });
            if modal.should_close() { intruder.confirm_start = false; }
        }
        if intruder.show_results() && let Some(dir) = history_dir {
            intruder.history_controls(ui, &dir);
        }
        if let Some(e) = &intruder.error {
            ui.colored_label(RED, e);
        }
        ui.separator();
        match intruder.section {
            IntruderSection::Positions | IntruderSection::Payloads | IntruderSection::Analysis => {
                ui.add_enabled_ui(!running, |ui| {
                    let config = &mut intruder.data.config;
                    ui.horizontal_wrapped(|ui| {
                        ui.label("宛先");
                        ui.add(egui::TextEdit::singleline(&mut config.origin).desired_width(280.0));
                        ui.label("置換方法");
                        egui::ComboBox::from_id_salt("intruder_kind")
                            .selected_text(config.kind.label())
                            .show_ui(ui, |ui| {
                                for kind in AttackType::ALL {
                                    ui.selectable_value(&mut config.kind, kind, kind.label());
                                }
                            });
                        ui.label("並列数");
                        ui.add(egui::DragValue::new(&mut config.concurrency).range(1..=MAX_CONCURRENCY));
                        ui.label("送信間隔 (ms)");
                        ui.add(egui::DragValue::new(&mut config.interval_ms).range(0..=60_000));
                        ui.checkbox(&mut config.fix_content_length, "Content-Length を自動更新");
                    });
                    let explanation = match config.kind {
                        AttackType::Sniper => "1か所ずつリストの値に置き換えます。他の箇所は元の値のままです。",
                        AttackType::BatteringRam => "リストから値を1つ取り出し、すべての箇所をその値に置き換えます。",
                        AttackType::Pitchfork => "各リストの1行目どうし、2行目どうしの順に送ります。最も短いリストの末尾で終了します。",
                        AttackType::ClusterBomb => "各リストから値を1つずつ選び、すべての組み合わせを送ります。",
                    };
                    ui.label(RichText::new(explanation).weak());
                    match config.count() {
                        Ok(n) => {
                            ui.label(format!(
                                "置換位置: {}  /  送信予定: {n} 件{}",
                                payload_positions(&config.text).map_or(0, |p| p.len()),
                                if config.send_baseline { format!("（ほかに基準として元のリクエストを {BASELINE_REQUESTS} 件）") } else { String::new() }
                            ));
                        }
                        Err(e) => {
                            ui.label(RichText::new(e).weak());
                        }
                    }
                    match intruder.section {
                        IntruderSection::Positions => position_editor(ui, config, &mut intruder.error),
                        IntruderSection::Analysis => analysis_editor(ui, config),
                        _ => payload_editor(ui, config, &mut intruder.selected_set, &mut intruder.error),
                    }
                });
            }
            IntruderSection::Results => self.intruder_results(ui),
        }
        if start {
            self.start_intruder();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::editor::mark_selection;

    #[test]
    fn automatically_marks_values_and_keeps_request_bytes() {
        let original =
            "POST /?q=あ&q= HTTP/1.1\nHost: x\nCookie: sid=abc; t=z\nContent-Type: application/x-www-form-urlencoded\n\na=1&b=hello+world";
        let mut text = original.to_string();
        mark_parameter_values(&mut text);
        assert_eq!(payload_positions(&text).unwrap().len(), 6);
        assert!(text.contains("q=§あ§&q=§§"));
        assert!(text.contains("sid=§abc§; t=§z§"));
        assert!(text.contains("a=§1§&b=§hello+world§"));
        mark_parameter_values(&mut text);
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
            config: IntruderConfig {
                binary_body: Some(vec![0, 255]),
                sets: vec![set],
                ..IntruderConfig::default()
            },
            results: vec![AttackResult {
                number: 1,
                payloads: vec![(1, "a b".into())],
                flow_id: Some(10),
                status: Some(200),
                duration_us: 1200,
                response_len: 42,
                error: None,
                analysis: Some(Default::default()),
            }],
            total: 3,
            interrupted: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&saved).unwrap();
        let back: SavedIntruder = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
        assert_eq!(back.config.count().unwrap(), 3);
        // 判定の無い版で保存した結果も読める
        let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
        old["results"][0].as_object_mut().unwrap().remove("analysis");
        let old: SavedIntruder = serde_json::from_value(old).unwrap();
        assert!(old.results[0].analysis.is_none());
    }
}
