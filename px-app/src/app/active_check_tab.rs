//! 能動チェックタブ: ログの通信をもとに少量のリクエストを送り、同時実行・連番 ID・隠しファイル・記号・全角の扱いを調べる。
//! 設定と結果の表は保存しない（送った通信はログに「能動チェック」として残る）。

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_proxy::Origin;
use px_proxy::access_check::AccessTarget;
use px_proxy::active_check::{self, CheckConfig, CheckKind, CheckRow, Finding, MAX_ID_RANGE, MAX_RACE};
use px_store::FlowSource;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::style::{RED, yellow};
use super::{PxApp, Tab};

/// 一度に調べる通信の上限（リクエストをまとめてメモリに読むため）
const MAX_TARGETS: usize = 1000;
/// 隠しファイルの一覧の上限
const MAX_PATHS: usize = 500;

/// よく確認する公開してはいけないファイル・管理画面の、少数の初期リスト。ファイルから読み込んで置き換えられる。
const DEFAULT_PATHS: &str = "\
/.git/HEAD
/.git/config
/.svn/entries
/.env
/.DS_Store
/.htaccess
/web.config
/robots.txt
/sitemap.xml
/crossdomain.xml
/server-status
/phpinfo.php
/admin/
/backup/
/WEB-INF/web.xml
/actuator/health
/swagger-ui.html
/api-docs
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Race,
    SequentialId,
    HiddenPaths,
    Symbols,
    Encoding,
}

impl Mode {
    const ALL: [Mode; 5] = [Mode::Race, Mode::SequentialId, Mode::HiddenPaths, Mode::Symbols, Mode::Encoding];

    fn label(self) -> &'static str {
        match self {
            Mode::Race => "同時実行",
            Mode::SequentialId => "連番 ID",
            Mode::HiddenPaths => "隠しファイル",
            Mode::Symbols => "記号",
            Mode::Encoding => "全角の正規化",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Mode::Race => "同じリクエストを少数だけ同時に送ります。クーポン・ポイント・在庫など 1 回だけ成功すべき処理が、複数回成功しないかを見ます。更新系なので「更新系も送る」を有効にしたときだけ送ります。",
            Mode::SequentialId => "URL の末尾に近い数値を前後に少しずらして、同じ認証情報で送ります。2xx で元と違う内容が返れば、他人の資源が見えている候補です。",
            Mode::HiddenPaths => "対象の通信のホストごとに、下の一覧のパスを 1 回ずつ GET します。2xx・401・403 は存在する候補です。",
            Mode::Symbols => "各パラメータ（Query・Cookie・form・JSON）に記号 ' \" < > を入れ、エスケープされずに返るか、エラーが出るかを見ます。",
            Mode::Encoding => "各パラメータに < > とその全角を入れます。エスケープの後に全角を半角にするサーバでは、全角だけが素の記号に戻ります（フィルタのすり抜けの候補）。",
        }
    }
}

struct RunningCheck {
    cancel: watch::Sender<bool>,
    results: Receiver<CheckRow>,
    handle: JoinHandle<()>,
}

pub(super) struct ActiveCheckState {
    /// 調べる通信の ID（追加した順）
    targets: Vec<i64>,
    mode: Mode,
    race_count: usize,
    id_range: i64,
    paths: String,
    allow_updates: bool,
    interval_ms: u64,
    results: Vec<CheckRow>,
    running: Option<RunningCheck>,
    cancelled: bool,
    review_only: bool,
    selected: Option<usize>,
}

impl Default for ActiveCheckState {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            mode: Mode::HiddenPaths,
            race_count: 5,
            id_range: 3,
            paths: DEFAULT_PATHS.into(),
            allow_updates: false,
            interval_ms: 300,
            results: Vec::new(),
            running: None,
            cancelled: false,
            review_only: false,
            selected: None,
        }
    }
}

impl ActiveCheckState {
    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    #[cfg(test)]
    pub(super) fn findings(&self) -> Vec<Finding> {
        self.results.iter().map(|r| r.finding).collect()
    }

    #[cfg(test)]
    pub(super) fn use_race(&mut self, count: usize, allow_updates: bool) {
        self.mode = Mode::Race;
        self.race_count = count;
        self.allow_updates = allow_updates;
        self.interval_ms = 0;
    }

    fn path_list(&self) -> Vec<String> {
        self.paths.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(MAX_PATHS).map(String::from).collect()
    }

    fn config(&self) -> CheckConfig {
        let kind = match self.mode {
            Mode::Race => CheckKind::Race { count: self.race_count },
            Mode::SequentialId => CheckKind::SequentialId { range: self.id_range },
            Mode::HiddenPaths => CheckKind::HiddenPaths { paths: self.path_list() },
            Mode::Symbols => CheckKind::Symbols,
            Mode::Encoding => CheckKind::Encoding,
        };
        CheckConfig { kind, allow_updates: self.allow_updates, interval_ms: self.interval_ms }
    }

    /// 送る通信のおおよその数（上限の目安として表示する）
    fn estimate(&self) -> usize {
        let n = self.targets.len();
        match self.mode {
            Mode::Race => n * self.race_count,
            Mode::SequentialId => n * (1 + 2 * self.id_range as usize),
            Mode::HiddenPaths => self.path_list().len(),
            Mode::Symbols | Mode::Encoding => n,
        }
    }
}

impl PxApp {
    pub(super) fn add_to_active_check(&mut self, ids: &[i64]) {
        let check = &mut self.active_check;
        let mut added = 0;
        for &id in ids {
            if check.targets.len() < MAX_TARGETS && !check.targets.contains(&id) {
                check.targets.push(id);
                added += 1;
            }
        }
        self.status_message = format!("能動チェックに {added} 件を追加しました（計 {} 件、最大 {MAX_TARGETS} 件）", check.targets.len());
    }

    fn start_active_check(&mut self) {
        let Some(reader) = &self.reader else { return };
        if self.active_check.running() {
            return;
        }
        let mut targets = Vec::new();
        for &id in &self.active_check.targets {
            match reader.detail(id) {
                Ok(Some(d)) if d.summary.source != FlowSource::Tunnel => targets.push(AccessTarget {
                    flow_id: id,
                    origin: Origin { https: d.summary.scheme == "https", host: d.summary.host, port: d.summary.port },
                    method: d.summary.method,
                    target: d.summary.target,
                    head: d.req_head,
                    body: d.req_body,
                }),
                // 削除された通信と、リクエストの記録が無い通信は飛ばす
                Ok(_) => {}
                Err(e) => {
                    self.status_message = format!("読み込みに失敗: {e}");
                    return;
                }
            }
        }
        let config = self.active_check.config();
        let (tx, results) = channel();
        let (cancel, cancel_rx) = watch::channel(false);
        let (ctx, repaint) = (self.proxy_ctx.clone(), self.egui_ctx.clone());
        let handle = self.runtime.spawn(async move {
            active_check::run(ctx, targets, config, cancel_rx, |r| {
                let _ = tx.send(r);
                repaint.request_repaint();
            })
            .await;
            repaint.request_repaint();
        });
        let check = &mut self.active_check;
        check.results.clear();
        check.selected = None;
        check.cancelled = false;
        check.running = Some(RunningCheck { cancel, results, handle });
        self.status_message = format!("能動チェック（{}）を開始しました", check.mode.label());
    }

    pub(super) fn poll_active_check(&mut self) {
        let check = &mut self.active_check;
        let Some(run) = &check.running else { return };
        check.results.extend(run.results.try_iter());
        if !run.handle.is_finished() {
            self.egui_ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        let run = check.running.take().expect("checked above");
        check.results.extend(run.results.try_iter());
        check.cancelled = *run.cancel.borrow();
        let failed = self.runtime.block_on(run.handle).is_err();
        let review = check.results.iter().filter(|r| r.finding.needs_review()).count();
        self.status_message = format!(
            "能動チェック: {}（要確認 {review} 件 / 結果 {} 件）",
            if failed { "異常終了" } else if check.cancelled { "中止" } else { "完了" },
            check.results.len()
        );
    }

    /// 送信を止めて終了を待つ。別の案件へ記録しないよう、案件を閉じる前に呼ぶ。
    pub(super) fn clear_active_check(&mut self) {
        if let Some(run) = self.active_check.running.take() {
            let _ = run.cancel.send(true);
            let _ = self.runtime.block_on(run.handle);
        }
        self.active_check = ActiveCheckState::default();
    }

    pub(super) fn active_check_tab(&mut self, ui: &mut egui::Ui) {
        let has_scope = self.settings.scope.has_include();
        let check = &mut self.active_check;
        let running = check.running();
        let mut start = false;
        let mut add_shown = false;
        let mut load_paths = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(run) = &check.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
            } else {
                let ready = has_scope && (!check.targets.is_empty()) && (check.mode != Mode::HiddenPaths || !check.path_list().is_empty());
                start = ui.add_enabled(ready, egui::Button::new("▶ 開始")).clicked();
                ui.label(format!("通信 {} 件・送信 約 {} 回（上限 {}）", check.targets.len(), check.estimate().min(active_check::MAX_REQUESTS), active_check::MAX_REQUESTS));
            }
            ui.separator();
            ui.add_enabled_ui(!running, |ui| {
                add_shown = ui.button("ログに表示中の通信を追加").on_hover_text("ログの絞り込みの結果をまとめて追加します").clicked();
                if ui.button("対象をクリア").clicked() {
                    check.targets.clear();
                }
                ui.label("送信間隔 (ms)");
                ui.add(egui::DragValue::new(&mut check.interval_ms).range(0..=60_000));
                ui.checkbox(&mut check.allow_updates, "更新系のメソッド（POST・PUT・PATCH など）も送る").on_hover_text("送るたびにデータが登録・変更されます。DELETE とログアウト・削除らしい通信は、有効にしても送りません");
            });
        });
        if !has_scope {
            ui.colored_label(RED, "「診断対象 / ルール」タブで、診断対象に含めるホストを設定してください（設定したホストにだけ送ります）");
        }
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("チェック:");
                for mode in Mode::ALL {
                    ui.selectable_value(&mut check.mode, mode, mode.label());
                }
                ui.separator();
                match check.mode {
                    Mode::Race => {
                        ui.label("同時に送る数");
                        ui.add(egui::DragValue::new(&mut check.race_count).range(2..=MAX_RACE));
                    }
                    Mode::SequentialId => {
                        ui.label("前後にずらす幅 ±");
                        ui.add(egui::DragValue::new(&mut check.id_range).range(1..=MAX_ID_RANGE));
                    }
                    Mode::HiddenPaths => {
                        load_paths = ui.button("一覧をファイルから読み込む…").on_hover_text("1 行に 1 パス。# で始まる行は無視します").clicked();
                        if ui.button("初期の一覧に戻す").clicked() {
                            check.paths = DEFAULT_PATHS.into();
                        }
                        ui.label(format!("{} 件（最大 {MAX_PATHS} 件）", check.path_list().len()));
                    }
                    Mode::Symbols | Mode::Encoding => {}
                }
            });
            ui.label(RichText::new(check.mode.help()).weak());
            if check.mode == Mode::HiddenPaths {
                egui::ScrollArea::vertical().id_salt("active_paths").max_height(120.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut check.paths).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(4));
                });
            }
        });
        ui.label(RichText::new("送るのは診断対象のホストだけです。大量の送信は DoS と誤解されるため、送信数に上限を設けています。").small().weak());
        ui.separator();

        let mut clicked = None;
        let mut compare = None;
        let mut repeater = None;
        ui.horizontal(|ui| {
            ui.checkbox(&mut check.review_only, "要確認のみ");
            let count = |f: Finding| check.results.iter().filter(|r| r.finding == f).count();
            for f in [Finding::Interesting, Finding::Normal, Finding::Unknown, Finding::Skipped] {
                ui.label(RichText::new(format!("{}: {}", f.label(), count(f))).weak());
            }
            if check.cancelled {
                ui.label("（中止）");
            }
        });
        let shown: Vec<usize> = (0..check.results.len()).filter(|&i| !check.review_only || check.results[i].finding.needs_review()).collect();
        ui.style_mut().interaction.selectable_labels = false;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        TableBuilder::new(ui)
            .id_salt("active_check_results")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(64.0))
            .column(Column::initial(180.0).clip(true))
            .column(Column::initial(380.0).clip(true))
            .column(Column::exact(100.0))
            .column(Column::exact(60.0))
            .column(Column::remainder().at_least(120.0).clip(true))
            .header(row_h, |mut header| {
                for name in ["通信", "試したこと", "URL", "判定", "Status", "備考"] {
                    header.col(|ui| {
                        ui.strong(name);
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, shown.len(), |mut row| {
                    let index = shown[row.index()];
                    let r = &check.results[index];
                    row.set_selected(check.selected == Some(index));
                    row.col(|ui| {
                        if r.source_flow > 0 {
                            ui.label(format!("#{}", r.source_flow));
                        }
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&r.label).truncate()).on_hover_text(&r.label);
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&r.url).truncate()).on_hover_text(&r.url);
                    });
                    row.col(|ui| {
                        let text = RichText::new(r.finding.label());
                        ui.label(if r.finding.needs_review() { text.color(yellow(ui)).strong() } else { text });
                    });
                    row.col(|ui| {
                        if let Some(s) = r.status {
                            ui.label(s.to_string());
                        }
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&r.detail).truncate()).on_hover_text(&r.detail);
                    });
                    let response = row.response();
                    if response.clicked()
                        && let Some(id) = r.flow_id.or((r.source_flow > 0).then_some(r.source_flow))
                    {
                        clicked = Some((index, id));
                    }
                    response.context_menu(|ui| {
                        if let Some(sent) = r.flow_id {
                            if r.source_flow > 0 && ui.button("元の通信とデータ比較").clicked() {
                                compare = Some((r.source_flow, sent));
                            }
                            if ui.button("再送信で開く").clicked() {
                                repeater = Some(sent);
                            }
                        }
                        if r.source_flow > 0 && ui.button("元にした通信を表示").clicked() {
                            clicked = Some((index, r.source_flow));
                        }
                    });
                });
            });

        if let Some((index, id)) = clicked {
            self.active_check.selected = Some(index);
            self.select_flow(id);
        }
        if add_shown {
            let ids = self.history.ids.clone();
            self.add_to_active_check(&ids);
        }
        if load_paths && let Some(path) = rfd::FileDialog::new().set_title("隠しファイルの一覧").pick_file() {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    self.active_check.paths = String::from_utf8_lossy(&bytes).into_owned();
                    self.status_message = format!("一覧を読み込みました（{} 件）", self.active_check.path_list().len());
                }
                Err(e) => self.status_message = format!("読み込みに失敗: {e}"),
            }
        }
        if let Some((base, sent)) = compare {
            self.send_to_comparer(base);
            self.send_to_comparer(sent);
            self.tab = Tab::Comparer;
        }
        if let Some(id) = repeater {
            self.send_to_repeater(id);
        }
        if start {
            self.start_active_check();
        }
    }
}
