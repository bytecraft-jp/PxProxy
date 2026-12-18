//! 権限チェックタブ: ログの通信を別の利用者（未ログインを含む）の認証情報で送り直し、応答を比べる。
//! 利用者の設定は settings.toml に保存する。結果の表は保存しない（送った通信はログに残る）。

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_proxy::Origin;
use px_proxy::access_check::{self, AccessResult, AccessTarget, Identity, Verdict};
use px_store::FlowSource;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::style::{RED, yellow};
use super::{PxApp, Tab};

/// 一度に調べる通信の上限（リクエストをまとめてメモリに読むため）
const MAX_TARGETS: usize = 1000;

struct RunningCheck {
    cancel: watch::Sender<bool>,
    results: Receiver<AccessResult>,
    handle: JoinHandle<()>,
}

/// 結果の表に出す行。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum View {
    #[default]
    All,
    Review,
    Only(Verdict),
}

impl View {
    fn shows(self, v: Verdict) -> bool {
        match self {
            View::All => true,
            View::Review => v.needs_review(),
            View::Only(only) => v == only,
        }
    }
}

/// 判定の意味（結果の件数のボタンと表の「判定」に出す）。
fn verdict_help(v: Verdict) -> &'static str {
    match v {
        Verdict::Same => "一致率 90% 以上。この利用者にも、記録したときとほぼ同じ内容が返りました。見えてよい内容か確認してください（要確認）",
        Verdict::Partial => "一致率 50〜89%。内容の一部が同じです。見えてはいけない情報が含まれていないか確認してください（要確認）",
        Verdict::Different => "2xx ですが一致率 50% 未満。ログイン画面やエラー画面など、別の内容が返ったと考えられます",
        Verdict::Denied => "2xx 以外（401・403・リダイレクトなど）が返りました。アクセスできていません",
        Verdict::Unknown => "元の認証情報で送り直しても 2xx にならない（セッション切れなど）か、通信エラーです。ログインし直して記録し直してください",
        Verdict::Skipped => "更新系・ログアウト・削除などのため、安全のため送っていません",
    }
}

#[derive(Default)]
pub(super) struct AccessCheckState {
    /// 調べる通信の ID（追加した順）
    targets: Vec<i64>,
    results: Vec<AccessResult>,
    running: Option<RunningCheck>,
    cancelled: bool,
    failed: bool,
    view: View,
    selected: Option<usize>,
    /// 「① 調べる通信」で選んだ通信の詳細を出している
    showing_target: bool,
}

impl AccessCheckState {
    pub(super) fn has_selection(&self) -> bool {
        self.selected.is_some() || self.showing_target
    }

    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    #[cfg(test)]
    pub(super) fn verdicts(&self) -> Vec<Verdict> {
        self.results.iter().map(|r| r.verdict).collect()
    }
}

impl PxApp {
    pub(super) fn add_to_access_check(&mut self, ids: &[i64]) {
        let check = &mut self.access_check;
        let mut added = 0;
        for &id in ids {
            if check.targets.len() < MAX_TARGETS && !check.targets.contains(&id) {
                check.targets.push(id);
                added += 1;
            }
        }
        self.status_message = format!("権限チェックに {added} 件を追加しました（計 {} 件、最大 {MAX_TARGETS} 件）", check.targets.len());
    }

    fn start_access_check(&mut self) {
        let Some(reader) = &self.reader else { return };
        if self.access_check.running() {
            return;
        }
        let mut targets = Vec::new();
        for &id in &self.access_check.targets {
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
        let (tx, results) = channel();
        let (cancel, cancel_rx) = watch::channel(false);
        let (ctx, repaint) = (self.proxy_ctx.clone(), self.egui_ctx.clone());
        let handle = self.runtime.spawn(async move {
            access_check::run(ctx, targets, cancel_rx, |r| {
                let _ = tx.send(r);
                repaint.request_repaint();
            })
            .await;
            repaint.request_repaint();
        });
        let check = &mut self.access_check;
        check.results.clear();
        check.selected = None;
        check.cancelled = false;
        check.failed = false;
        check.running = Some(RunningCheck { cancel, results, handle });
        self.status_message = "権限チェックを開始しました".into();
    }

    pub(super) fn poll_access_check(&mut self) {
        let check = &mut self.access_check;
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
        let review = check.results.iter().filter(|r| r.verdict.needs_review()).count();
        self.status_message = format!(
            "権限チェック: {}（要確認 {review} 件 / 結果 {} 件）",
            if failed { "異常終了" } else if check.cancelled { "中止" } else { "完了" },
            check.results.len()
        );
    }

    /// 送信を止めて終了を待つ。別の案件へ記録しないよう、案件を閉じる前に呼ぶ。
    pub(super) fn clear_access_check(&mut self) {
        if let Some(run) = self.access_check.running.take() {
            let _ = run.cancel.send(true);
            let _ = self.runtime.block_on(run.handle);
        }
        self.access_check = AccessCheckState::default();
    }

    pub(super) fn access_check_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("access_page")
            .auto_shrink([false, false])
            .show(ui, |ui| self.access_check_contents(ui));
    }

    fn access_check_contents(&mut self, ui: &mut egui::Ui) {
        let running = self.access_check.running();
        let state = {
            let check = &self.access_check;
            if running {
                "実行中"
            } else if check.failed {
                "異常終了"
            } else if check.cancelled {
                "中止しました"
            } else if check.results.is_empty() {
                "未実行"
            } else {
                "実行終了"
            }
        };
        let mut close_detail = false;
        ui.horizontal_wrapped(|ui| {
            ui.heading("権限チェック");
            ui.separator();
            ui.strong(state);
            if self.access_check.has_selection() && ui.button("詳細を閉じる").clicked() {
                close_detail = true;
            }
        });
        ui.label("ログの通信を別の利用者（未ログインを含む）として送り直し、記録したときと同じ内容が見えてしまわないかを調べます。");
        ui.label(RichText::new("手順: ① 調べる通信を登録 → ② 比べる利用者を設定 → ③ 開始 → ④ 結果の「要確認」を確認").strong());
        if !running && self.access_check.results.is_empty() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.strong("このチェックは必要？");
                ui.label("本人だけが読める請求書など、ログイン状態や利用者によって閲覧できる内容が違う場合に使います。");
                ui.label("全員に同じ内容を公開しているページなら、このチェックは不要です。");
                ui.label("事前に通信ログが必要です。この画面はサイトを自動巡回しません。ログにない画面や操作は確認できません。");
            });
        }
        ui.add_space(6.0);

        // ① 調べる通信
        let mut targets = std::mem::take(&mut self.access_check.targets);
        let target_action = self.check_targets_section(ui, &mut targets, "権限チェック", MAX_TARGETS, running);
        self.access_check.targets = targets;
        ui.separator();

        // ② 比べる利用者
        let mut settings = self.settings.clone();
        let config = &mut settings.access_check;
        let people: Vec<&str> =
            config.identities.iter().filter(|i| i.enabled && i.error().is_none()).map(|i| if i.name.is_empty() { "（名前なし）" } else { i.name.as_str() }).collect();
        let people_count = people.len();
        ui.horizontal_wrapped(|ui| {
            ui.heading("② 比べる利用者");
            ui.strong(format!("有効 {people_count} 人"));
            if people_count > 0 {
                ui.label(people.join("、"));
            }
        });
        ui.label("登録した通信を、ここに書いた利用者のヘッダ（Cookie など）に差し替えて送ります。ヘッダを空にすると未ログインとして送ります。");
        egui::CollapsingHeader::new("利用者の認証情報を表示・編集").default_open(people_count == 0).show(ui, |ui| {
            ui.label(RichText::new("認証情報は settings.toml に平文で保存され、案件の zip にも含まれます。共有時はご注意ください。").small());
            ui.add_enabled_ui(!running, |ui| identities_editor(ui, &mut config.identities));
        });
        ui.separator();

        // ③ 送信
        let check = &mut self.access_check;
        let mut start = false;
        let has_scope = settings.scope.has_include();
        let mut open_scope = false;
        ui.heading("③ 送信");
        ui.label("「開始」でログの通信を実際に送り直します。許可を得た環境だけで使用してください。");
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("送信間隔");
                ui.add(egui::DragValue::new(&mut config.interval_ms).range(0..=60_000).suffix(" ミリ秒"));
                ui.checkbox(&mut config.allow_updates, "更新系のメソッド（POST・PUT・PATCH など）も送る")
                    .on_hover_text("送るたびにデータが登録・変更されます。元の認証情報でも 1 回送り直します");
            });
        });
        if config.allow_updates {
            ui.colored_label(yellow(ui), "更新を許可しています。データが重複して登録・変更されるおそれがあります。");
        }
        ui.small("DELETE と、ログアウトや削除と判定した通信は送りません。すべての変更を防げるわけではありません。");
        if !running {
            let mut missing = Vec::new();
            if check.targets.is_empty() {
                missing.push("① で調べる通信を登録してください");
            }
            if people_count == 0 {
                missing.push("② で有効な利用者を 1 人以上設定してください");
            }
            for m in &missing {
                ui.colored_label(RED, format!("・{m}"));
            }
            if !has_scope {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(RED, "・送信先にしてよいホストが未設定です（診断対象に含めたホストにだけ送ります）");
                    open_scope = ui.button("「診断対象 / ルール」を開く").clicked();
                });
            }
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(run) = &check.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
                ui.label("中止しても送信済みの操作は取り消せません。");
            } else {
                let ready = !check.targets.is_empty() && people_count > 0 && has_scope;
                start = ui.add_enabled(ready, egui::Button::new("▶ 開始")).clicked();
                ui.label(format!("通信 {} 件 × 利用者 {people_count} 人", check.targets.len()))
                    .on_hover_text("利用者ごとに 1 回ずつ送ります。比べるために、元の認証情報でも 1 回送り直します");
            }
        });
        ui.separator();

        // ④ 結果
        let mut clicked = None;
        let mut compare = None;
        let mut repeater = None;
        ui.horizontal_wrapped(|ui| {
            ui.heading("④ 結果");
            ui.small("一覧は案件に保存されません。送信した通信はログに残ります。");
        });
        if check.results.is_empty() {
            ui.weak(if running {
                "結果を待っています。"
            } else if check.cancelled || check.failed {
                "結果はありません。"
            } else {
                "まだ比較していません。ここに利用者ごとの結果が表示されます。"
            });
        } else {
            ui.label("「要確認」は、別の利用者にも元と同じ内容が見えた通信です。権限の不備とは限らないので、内容を見て判断してください。");
            ui.small("結果は比較した通信だけのものです。件数は確認済みの画面数ではありません。未送信や判定不能は安全を意味しません。");
            ui.horizontal_wrapped(|ui| {
                ui.label("表示:");
                let total = check.results.len();
                let review = check.results.iter().filter(|r| r.verdict.needs_review()).count();
                ui.selectable_value(&mut check.view, View::All, format!("すべて {total}"));
                ui.selectable_value(&mut check.view, View::Review, RichText::new(format!("要確認 {review}")).color(yellow(ui)).strong())
                    .on_hover_text("「同じ応答」と「一部が同じ」");
                ui.separator();
                for v in [Verdict::Same, Verdict::Partial, Verdict::Different, Verdict::Denied, Verdict::Unknown, Verdict::Skipped] {
                    let n = check.results.iter().filter(|r| r.verdict == v).count();
                    ui.selectable_value(&mut check.view, View::Only(v), format!("{} {n}", v.label())).on_hover_text(verdict_help(v));
                }
            });
            let view = check.view;
            let shown: Vec<usize> = (0..check.results.len()).filter(|&i| view.shows(check.results[i].verdict)).collect();
            if shown.is_empty() {
                ui.label("この表示に該当する結果はありません。");
            }
            ui.small("行をクリックすると、その利用者で送った通信を下に表示します。右クリックで元の応答とのデータ比較。");
            ui.style_mut().interaction.selectable_labels = false;
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            TableBuilder::new(ui)
                .id_salt("access_check_results")
                .min_scrolled_height(100.0)
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(64.0))
                .column(Column::exact(70.0))
                .column(Column::initial(420.0).clip(true))
                .column(Column::initial(120.0).clip(true))
                .column(Column::exact(100.0))
                .column(Column::exact(100.0))
                .column(Column::exact(64.0))
                .column(Column::remainder().at_least(120.0).clip(true))
                .header(row_h, |mut header| {
                    let heads = [
                        ("元の通信", "登録した通信の番号"),
                        ("メソッド", ""),
                        ("URL", ""),
                        ("利用者", "② で設定した利用者"),
                        ("判定", "判定の意味は、上の件数のボタンにマウスを乗せると表示します"),
                        ("Status", "元の認証情報で送り直したとき → この利用者で送ったとき"),
                        ("一致率", "元の認証情報の応答と、この利用者の応答の本文がどれだけ似ているか"),
                        ("備考", ""),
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
                            ui.label(format!("#{}", r.source_flow));
                        });
                        row.col(|ui| {
                            ui.label(&r.method);
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&r.url).truncate()).on_hover_text(&r.url);
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&r.identity).truncate());
                        });
                        row.col(|ui| {
                            let text = RichText::new(r.verdict.label());
                            ui.label(if r.verdict.needs_review() { text.color(yellow(ui)).strong() } else { text }).on_hover_text(verdict_help(r.verdict));
                        });
                        row.col(|ui| {
                            let status = |s: Option<u16>| s.map_or("-".into(), |s| s.to_string());
                            if r.verdict != Verdict::Skipped {
                                ui.label(format!("{} → {}", status(r.base.1), status(r.sent.1))).on_hover_text("元の認証情報 → この利用者");
                            }
                        });
                        row.col(|ui| {
                            if let Some(s) = r.similarity {
                                ui.label(format!("{s}%"));
                            }
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&r.note).truncate()).on_hover_text(&r.note);
                        });
                        let response = row.response();
                        if response.clicked() {
                            clicked = Some((index, r.sent.0.or(r.base.0).unwrap_or(r.source_flow)));
                        }
                        response.context_menu(|ui| {
                            if let (Some(base), Some(sent)) = (r.base.0, r.sent.0) {
                                if ui.button("元の認証情報の応答とデータ比較").clicked() {
                                    compare = Some((base, sent));
                                }
                                if ui.button("再送信で開く").clicked() {
                                    repeater = Some(sent);
                                }
                            }
                            if ui.button("元にした通信を表示").clicked() {
                                clicked = Some((index, r.source_flow));
                            }
                        });
                    });
                });
        }

        if close_detail {
            self.access_check.selected = None;
            self.access_check.showing_target = false;
        }
        if let Some((index, id)) = clicked {
            self.access_check.selected = Some(index);
            self.access_check.showing_target = false;
            self.select_flow(id);
        }
        if settings != self.settings {
            self.apply_settings(settings);
        }
        if let Some(action) = target_action
            && self.apply_target_action(action).is_some()
        {
            self.access_check.selected = None;
            self.access_check.showing_target = true;
        }
        if open_scope {
            self.tab = Tab::Settings;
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
            self.start_access_check();
        }
    }
}

fn identities_editor(ui: &mut egui::Ui, identities: &mut Vec<Identity>) {
    let mut remove = None;
    egui::ScrollArea::vertical().id_salt("access_identities").max_height(180.0).show(ui, |ui| {
        for (n, i) in identities.iter_mut().enumerate() {
            ui.push_id(n, |ui| {
                ui.horizontal_top(|ui| {
                    ui.checkbox(&mut i.enabled, "").on_hover_text("有効 / 無効");
                    ui.add(egui::TextEdit::singleline(&mut i.name).desired_width(140.0).hint_text("利用者 B"));
                    ui.add(
                        egui::TextEdit::multiline(&mut i.headers)
                            .hint_text("Cookie: session=…（1 行に 1 つ。空なら未ログイン）")
                            .desired_rows(1)
                            .desired_width(560.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    if ui.small_button("削除").clicked() {
                        remove = Some(n);
                    }
                });
                if let Some(e) = i.error() {
                    ui.colored_label(RED, e);
                }
            });
        }
    });
    if let Some(n) = remove {
        identities.remove(n);
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button("＋ 利用者を追加").clicked() {
            identities.push(Identity::default());
        }
        ui.label(
            RichText::new("元のリクエストの Cookie・Authorization と、ここに書いた名前のヘッダを除いてから、その利用者のヘッダを入れます。")
                .small()
                .weak(),
        );
    });
}
