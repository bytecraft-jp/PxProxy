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

#[derive(Default)]
pub(super) struct AccessCheckState {
    /// 調べる通信の ID（追加した順）
    targets: Vec<i64>,
    results: Vec<AccessResult>,
    running: Option<RunningCheck>,
    cancelled: bool,
    review_only: bool,
    selected: Option<usize>,
}

impl AccessCheckState {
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
        let mut settings = self.settings.clone();
        let config = &mut settings.access_check;
        let check = &mut self.access_check;
        let running = check.running();
        let mut start = false;
        let mut add_shown = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(run) = &check.running {
                ui.spinner();
                if ui.add_enabled(!*run.cancel.borrow(), egui::Button::new("■ 中止")).clicked() {
                    let _ = run.cancel.send(true);
                }
            } else {
                let people = config.identities.iter().filter(|i| i.enabled && i.error().is_none()).count();
                let ready = !check.targets.is_empty() && people > 0 && settings.scope.has_include();
                start = ui.add_enabled(ready, egui::Button::new("▶ 開始")).clicked();
                ui.label(format!("通信 {} 件 × 利用者 {people} 人", check.targets.len()));
            }
            ui.separator();
            ui.add_enabled_ui(!running, |ui| {
                add_shown = ui.button("ログに表示中の通信を追加").on_hover_text("ログの絞り込みの結果をまとめて追加します").clicked();
                if ui.button("対象をクリア").clicked() {
                    check.targets.clear();
                }
                ui.label("送信間隔 (ms)");
                ui.add(egui::DragValue::new(&mut config.interval_ms).range(0..=60_000));
                ui.checkbox(&mut config.allow_updates, "更新系のメソッド（POST・PUT・PATCH など）も送る")
                    .on_hover_text("送るたびにデータが登録・変更されます。元の認証情報でも 1 回送り直します");
            });
        });
        if !settings.scope.has_include() {
            ui.colored_label(RED, "「診断対象 / ルール」タブで、診断対象に含めるホストを設定してください（設定したホストにだけ送ります）");
        }
        ui.label(
            RichText::new("ログの通信を、元の認証情報と下の利用者の認証情報でそれぞれ送り直し、応答を比べます。「同じ応答」「一部が同じ」は、その利用者に見えてよい内容かを確認してください。DELETE と、ログアウト・削除らしい URL・Body の通信は送りません。")
                .weak(),
        );
        egui::CollapsingHeader::new("利用者（認証情報）").default_open(true).show(ui, |ui| {
            ui.add_enabled_ui(!running, |ui| identities_editor(ui, &mut config.identities));
        });
        ui.separator();

        let mut clicked = None;
        let mut compare = None;
        let mut repeater = None;
        ui.horizontal(|ui| {
            ui.checkbox(&mut check.review_only, "要確認のみ");
            let count = |v: Verdict| check.results.iter().filter(|r| r.verdict == v).count();
            for v in [Verdict::Same, Verdict::Partial, Verdict::Different, Verdict::Denied, Verdict::Unknown, Verdict::Skipped] {
                ui.label(RichText::new(format!("{}: {}", v.label(), count(v))).weak());
            }
            if check.cancelled {
                ui.label("（中止）");
            }
        });
        let shown: Vec<usize> = (0..check.results.len()).filter(|&i| !check.review_only || check.results[i].verdict.needs_review()).collect();
        ui.style_mut().interaction.selectable_labels = false;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        TableBuilder::new(ui)
            .id_salt("access_check_results")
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
                for name in ["通信", "メソッド", "URL", "利用者", "判定", "Status", "一致率", "備考"] {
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
                        ui.label(if r.verdict.needs_review() { text.color(yellow(ui)).strong() } else { text });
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

        if let Some((index, id)) = clicked {
            self.access_check.selected = Some(index);
            self.select_flow(id);
        }
        if settings != self.settings {
            self.apply_settings(settings);
        }
        if add_shown {
            let ids = self.history.ids.clone();
            self.add_to_access_check(&ids);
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
            RichText::new("元のリクエストの Cookie・Authorization と、ここに書いた名前のヘッダを除いてから、その利用者のヘッダを入れます。settings.toml に平文で保存され、zip エクスポートにも含まれます。")
                .small()
                .weak(),
        );
    });
}
