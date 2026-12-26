//! 能動チェックタブ: ログの通信をもとに少量のリクエストを送り、同時実行・連番 ID・隠しファイル・記号・別表記・入力値の解釈・値の改ざんを調べる。
//! 設定と結果の表は保存しない（送った通信はログに「能動チェック」として残る）。

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_proxy::Origin;
use px_proxy::access_check::AccessTarget;
use px_proxy::active_check::{self, CheckConfig, CheckKind, CheckRow, Finding, MAX_ID_RANGE, MAX_RACE, Probe};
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
    Injection,
    Tamper,
}

impl Mode {
    const ALL: [Mode; 7] = [Mode::Race, Mode::SequentialId, Mode::Tamper, Mode::HiddenPaths, Mode::Symbols, Mode::Encoding, Mode::Injection];

    fn label(self) -> &'static str {
        match self {
            Mode::Race => "同時実行",
            Mode::SequentialId => "連番 ID",
            Mode::HiddenPaths => "隠しファイル",
            Mode::Symbols => "記号",
            Mode::Encoding => "別表記",
            Mode::Injection => "入力値の解釈",
            Mode::Tamper => "値の改ざん",
        }
    }

    /// 何を送って、何を見るか。
    fn what(self) -> &'static str {
        match self {
            Mode::Race => "登録した通信ごとに、同じリクエストを「同時に送る数」だけ同時に送ります。クーポンの二重使用・ポイントの二重付与など、1 回だけのはずの処理が重複して成功しないかを見ます。",
            Mode::SequentialId => "URL の末尾に近い数値（ID）を前後にずらして送り、他人のデータが見えないかを見ます。2xx で元と違う内容が返ったら「要確認」にします。",
            Mode::HiddenPaths => "登録した通信のホストごとに、下の一覧のパスを GET します。公開してはいけないファイルや管理画面が無いかを見ます。ホストごとに 1 件登録すれば十分です。",
            Mode::Symbols => "各パラメータの値に記号を入れて送り、記号がそのまま応答に出ないか（エスケープ漏れ）、SQL などのエラーが出ないかを見ます。",
            Mode::Encoding => "各パラメータに全角・二重エンコードなどの別表記の記号を入れて送り、サーバー側で素の記号に戻って応答に出ないか（フィルタのすり抜け）を見ます。",
            Mode::Injection => "各パラメータに少数の決まった値を入れて送り、入力がデータではなく SQL・テンプレート・コマンド・パスなどとして処理されていないかを見ます。元のリクエストも 2 回送ります。",
            Mode::Tamper => "金額・数量・権限・ID らしい名前のパラメータだけを、-1・0・true・前後の番号などに変えて送り、サーバーが受け付けないかを見ます。元のリクエストも 2 回送ります。",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Mode::Race => "同じ操作が重複して処理される可能性があります。注文や決済など、取り消せない操作に注意してください。",
            Mode::SequentialId => "元の通信とは異なるデータにアクセスする可能性があります。閲覧権限や個人情報の扱いに注意してください。",
            Mode::HiddenPaths => "元の通信とは別の場所にもアクセスします。一覧は送信先の候補で、実際に見つかったファイルではありません。",
            Mode::Symbols => "元の入力内容が変わります。サーバー側のエラーやログへの記録が発生する場合があります。",
            Mode::Encoding => "文字の表記の扱いに関する項目です。表記の違いだけでは問題の有無を判断できません。",
            Mode::Injection => "サーバー側のエラーや、WAF・監視の検知が発生する場合があります。更新系では、変えた値のデータが登録される可能性があります。",
            Mode::Tamper => "受け付けられると、実際の注文・金額・権限が変わる可能性があります。元に戻せる環境・アカウントで実行してください。",
        }
    }
}

struct RunningCheck {
    cancel: watch::Sender<bool>,
    results: Receiver<CheckRow>,
    handle: JoinHandle<()>,
}

/// 判定の意味（結果の件数のボタンと表の「判定」に出す）。
fn finding_help(f: Finding) -> &'static str {
    match f {
        Finding::Interesting => "人が内容を確認すべき兆候があります。問題が確定したわけではありません",
        Finding::Normal => "このチェックでは兆候が見つかりませんでした。安全が確認できたという意味ではありません",
        Finding::Unknown => "元の通信が 2xx でない・通信エラー・調べるパラメータが無い、などで判定できませんでした",
        Finding::Skipped => "更新系・ログアウト・削除などのため、または送信の上限に達したため、送っていません",
    }
}

pub(super) struct ActiveCheckState {
    /// 調べる通信の ID（追加した順）
    targets: Vec<i64>,
    mode: Mode,
    race_count: usize,
    id_range: i64,
    paths: String,
    probes: Vec<Probe>,
    allow_updates: bool,
    interval_ms: u64,
    results: Vec<CheckRow>,
    running: Option<RunningCheck>,
    cancelled: bool,
    failed: bool,
    last_mode: Option<Mode>,
    confirm_send: bool,
    /// 結果の表に出す判定。None ならすべて
    only: Option<Finding>,
    selected: Option<usize>,
    /// 「① 調べる通信」で選んだ通信の詳細を出している
    showing_target: bool,
}

impl Default for ActiveCheckState {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            mode: Mode::HiddenPaths,
            race_count: 5,
            id_range: 3,
            paths: DEFAULT_PATHS.into(),
            probes: Probe::ALL.to_vec(),
            allow_updates: false,
            interval_ms: 300,
            results: Vec::new(),
            running: None,
            cancelled: false,
            failed: false,
            last_mode: None,
            confirm_send: false,
            only: None,
            selected: None,
            showing_target: false,
        }
    }
}

impl ActiveCheckState {
    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    pub(super) fn has_selection(&self) -> bool {
        self.selected.is_some() || self.showing_target
    }

    fn status(&self) -> &'static str {
        if let Some(run) = &self.running {
            if *run.cancel.borrow() { "中止処理中" } else { "実行中" }
        } else if self.failed {
            "異常終了"
        } else if self.cancelled {
            "中止済み"
        } else if self.last_mode.is_some() {
            "処理終了"
        } else {
            "未実行"
        }
    }

    /// 画面の上に固定する見出し: 状態・中止・詳細を閉じる、と初回の説明。
    fn safety_summary(&mut self, ui: &mut egui::Ui) {
        let caution = yellow(ui);
        ui.horizontal_wrapped(|ui| {
            ui.heading("能動チェック");
            ui.separator();
            let color = if self.failed { RED } else if self.running() || self.cancelled { caution } else { ui.visuals().text_color() };
            ui.colored_label(color, RichText::new(self.status()).strong());
            if let Some(mode) = self.last_mode {
                ui.label(format!("{} の結果  {} 件", mode.label(), self.results.len()));
            }
            if let Some(run) = &self.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
                ui.label("中止しても送信済みの操作は取り消せません。");
            }
            if self.has_selection() && ui.button("詳細を閉じる").clicked() {
                self.selected = None;
                self.showing_target = false;
            }
        });
        if !self.running() && self.last_mode.is_none() {
            ui.strong("ログをもとに新しい通信を送り、サーバーの反応を調べます。");
            ui.label("記録済みの通信を見たいだけなら「ログ」や「通信分析」で確認できます。追加の送信は不要です。");
            ui.label("事前に通信ログが必要です。ログインの有無は問いません。全画面を自動で巡回する機能ではありません。");
            ui.label("送信の許可を得た環境でのみ使用してください。中止しても送信済みの操作は取り消せません。");
        }
        ui.label(RichText::new("手順: ① 調べる通信を登録 → ② チェックの種類を選ぶ → ③ 送信内容を確認して開始 → ④ 結果の「要確認」を確認").strong());
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) -> bool {
        if !self.confirm_send { return false; }
        let mut accepted = false;
        let dialog = egui::Modal::new(egui::Id::new("active_check_confirm")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.heading("実際に通信を送信しますか？");
            ui.label("この画面を開いただけでは送信されません。「キャンセル」で送信せずに戻れます。");
            ui.label(format!("対象の通信  {} 件　／　選択中の種類  {}", self.targets.len(), self.mode.label()));
            ui.label(format!("送信回数の上限  {} 回", active_check::MAX_REQUESTS));
            ui.label(self.mode.help());
            if self.allow_updates {
                ui.colored_label(RED, "更新系メソッドが許可されています。登録や変更は中止しても元に戻りません。");
            }
            if !self.results.is_empty() {
                ui.label(format!("前回の結果 {} 件は一覧から消えます。記録済みの通信はログに残ります。", self.results.len()));
            }
            ui.label("許可された範囲であることを確認してください。");
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("キャンセル").clicked() { self.confirm_send = false; }
                if ui.button("送信を開始する").clicked() { accepted = true; }
            });
        });
        if dialog.should_close() || accepted { self.confirm_send = false; }
        accepted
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
            Mode::Injection => CheckKind::Injection { probes: self.probes.clone() },
            Mode::Tamper => CheckKind::Tamper,
        };
        CheckConfig { kind, allow_updates: self.allow_updates, interval_ms: self.interval_ms }
    }

    /// 送る通信のおおよその数。パラメータの数で変わるものは None
    fn estimate(&self) -> Option<usize> {
        let n = self.targets.len();
        Some(match self.mode {
            Mode::Race => n * self.race_count,
            Mode::SequentialId => n * (1 + 2 * self.id_range as usize),
            Mode::HiddenPaths => self.path_list().len(),
            Mode::Symbols | Mode::Encoding | Mode::Injection | Mode::Tamper => return None,
        })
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
        check.failed = false;
        check.last_mode = Some(check.mode);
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
        check.failed = failed;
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
        egui::Frame::group(ui.style()).fill(ui.visuals().faint_bg_color).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.active_check.safety_summary(ui);
        });
        // 見出し（状態と中止ボタン）は固定し、設定と結果をスクロールする
        egui::ScrollArea::vertical()
            .id_salt("active_page")
            .auto_shrink([false, false])
            .show(ui, |ui| self.active_check_contents(ui));
    }

    fn active_check_contents(&mut self, ui: &mut egui::Ui) {
        let has_scope = self.settings.scope.has_include();
        let running = self.active_check.running();
        ui.add_space(4.0);

        // ① 調べる通信
        let mut targets = std::mem::take(&mut self.active_check.targets);
        let target_action = self.check_targets_section(ui, &mut targets, "能動チェック", MAX_TARGETS, running);
        self.active_check.targets = targets;
        ui.separator();

        // ② チェックの種類
        let check = &mut self.active_check;
        let mut load_paths = false;
        let mut open_scope = false;
        ui.heading("② チェックの種類");
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                for mode in Mode::ALL {
                    ui.selectable_value(&mut check.mode, mode, mode.label()).on_hover_text(mode.what());
                }
            });
            ui.label(check.mode.what());
            ui.horizontal_wrapped(|ui| {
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
                        ui.label(format!("送るパス {} 件（最大 {MAX_PATHS} 件）", check.path_list().len()));
                        load_paths = ui.button("一覧をファイルから読み込む…").on_hover_text("1 行に 1 パス。# で始まる行は無視します").clicked();
                        if ui.button("初期の一覧に戻す").clicked() {
                            check.paths = DEFAULT_PATHS.into();
                        }
                    }
                    Mode::Injection => {
                        for probe in Probe::ALL {
                            let mut on = check.probes.contains(&probe);
                            if ui.checkbox(&mut on, probe.label()).on_hover_text(probe.help()).changed() {
                                check.probes.retain(|p| *p != probe);
                                if on {
                                    check.probes.push(probe);
                                }
                            }
                        }
                    }
                    Mode::Symbols | Mode::Encoding | Mode::Tamper => {}
                }
            });
            ui.colored_label(yellow(ui), check.mode.help());
            if check.mode == Mode::HiddenPaths {
                egui::ScrollArea::vertical().id_salt("active_paths").max_height(120.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut check.paths).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(4));
                });
            }
        });
        ui.separator();

        // ③ 送信
        ui.heading("③ 送信");
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("送信間隔");
                ui.add(egui::DragValue::new(&mut check.interval_ms).range(0..=60_000).suffix(" ミリ秒"));
                ui.checkbox(&mut check.allow_updates, "データの登録・変更を伴う通信も許可（POST など）")
                    .on_hover_text("送信先のデータが登録・変更される場合があります。");
            });
        });
        if check.allow_updates {
            ui.colored_label(RED, "更新を許可中です。データが登録・変更される可能性があります。");
        } else {
            ui.small("更新系（POST など）の通信は送りません。それでもデータが変わらない保証はありません。");
        }
        let empty_paths = check.mode == Mode::HiddenPaths && check.path_list().is_empty();
        let empty_probes = check.mode == Mode::Injection && check.probes.is_empty();
        if !running {
            if empty_probes {
                ui.colored_label(RED, "・② で調べる項目を選んでください");
            }
            if check.targets.is_empty() {
                ui.colored_label(RED, "・① で調べる通信を登録してください");
            }
            if empty_paths {
                ui.colored_label(RED, "・② の送るパスの一覧が空です");
            }
            if !has_scope {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(RED, "・送信先にしてよいホストが未設定です（診断対象に含めたホストにだけ送ります）");
                    open_scope = ui.button("「診断対象 / ルール」を開く").clicked();
                });
            }
        }
        ui.horizontal_wrapped(|ui| {
            if running {
                ui.label("実行中です。止めるときは画面上の「■ 中止」を押してください。");
            } else {
                let ready = has_scope && !check.targets.is_empty() && !empty_paths && !empty_probes;
                if ui.add_enabled(ready, egui::Button::new("送信内容を確認…")).on_hover_text("確認の画面を出します。まだ送信しません").clicked() {
                    check.confirm_send = true;
                }
                if !ready {
                    check.confirm_send = false;
                }
                if ready {
                    let limit = active_check::MAX_REQUESTS;
                    ui.label(match check.estimate() {
                        Some(n) => format!("送信の目安  約 {} 回（上限 {limit} 回）", n.min(limit)),
                        None => format!("送信の回数はパラメータの数で変わります（上限 {limit} 回）"),
                    });
                }
            }
        });
        let start = check.confirm_dialog(ui.ctx());
        ui.separator();

        // ④ 結果
        let mut clicked = None;
        let mut compare = None;
        let mut repeater = None;
        ui.horizontal_wrapped(|ui| {
            ui.heading("④ 結果");
            ui.small("案件を閉じるとこの一覧は消えます。記録された通信は「ログ」に残ります。");
        });
        if check.results.is_empty() {
            ui.weak(if running {
                "まだ結果は届いていません。"
            } else if check.last_mode.is_none() {
                "未実行のため、表示する結果はありません。"
            } else {
                "結果はありません。安全性を確認できたという意味ではありません。"
            });
        } else {
            ui.label("結果は今回調べた範囲に限られます。「要確認」が 0 件でも、サイト全体の安全性は判断できません。");
            ui.horizontal_wrapped(|ui| {
                ui.label("表示:");
                ui.selectable_value(&mut check.only, None, format!("すべて {}", check.results.len()));
                for f in [Finding::Interesting, Finding::Normal, Finding::Unknown, Finding::Skipped] {
                    let n = check.results.iter().filter(|r| r.finding == f).count();
                    let text = RichText::new(format!("{} {n}", f.label()));
                    let text = if f.needs_review() { text.color(yellow(ui)).strong() } else { text };
                    ui.selectable_value(&mut check.only, Some(f), text).on_hover_text(finding_help(f));
                }
            });
            ui.small("行をクリックすると送った通信を下に表示します。右クリックで元の通信とのデータ比較。");
        }
        let only = check.only;
        let shown: Vec<usize> = (0..check.results.len()).filter(|&i| only.is_none_or(|f| check.results[i].finding == f)).collect();
        if !check.results.is_empty() && shown.is_empty() {
            ui.label("この表示に該当する行はありません。");
        }
        if !check.results.is_empty() {
        ui.style_mut().interaction.selectable_labels = false;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        TableBuilder::new(ui)
            .id_salt("active_check_results")
            .min_scrolled_height(100.0)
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
                let heads = [
                    ("元の通信", "登録した通信の番号"),
                    ("内容", "何を変えて送ったか"),
                    ("URL", ""),
                    ("判定", "判定の意味は、上の件数のボタンにマウスを乗せると表示します"),
                    ("HTTP", "送った通信のステータス"),
                    ("詳細", "判定の理由"),
                ];
                for (name, help) in heads {
                    header.col(|ui| {
                        let r = ui.strong(name);
                        if !help.is_empty() {
                            r.on_hover_text(help);
                        }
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
                        ui.label(if r.finding.needs_review() { text.color(yellow(ui)).strong() } else { text }).on_hover_text(finding_help(r.finding));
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
        }

        if let Some((index, id)) = clicked {
            self.active_check.selected = Some(index);
            self.active_check.showing_target = false;
            self.select_flow(id);
        }
        if let Some(action) = target_action
            && self.apply_target_action(action).is_some()
        {
            self.active_check.selected = None;
            self.active_check.showing_target = true;
        }
        if open_scope {
            self.tab = Tab::Settings;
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
