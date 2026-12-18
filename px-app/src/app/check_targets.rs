//! 権限チェック・能動チェックの「① 調べる通信」: 登録した通信の一覧。
//! 登録は「ログ」で行う（一覧の上のボタン、または行の右クリック）。ここではログの絞り込み条件を使わない。

use egui::RichText;

use super::PxApp;
use super::style::status_color;

/// 一覧で起きた操作。描画が終わってから反映する。
pub(super) enum TargetAction {
    /// 登録のために「ログ」を開く
    OpenLog,
    /// この通信を詳細に表示
    Show(i64),
}

impl PxApp {
    /// 登録した通信の一覧と、追加のボタン。`which` は画面の名前（右クリックメニューの「○○に追加」と合わせる）。
    pub(super) fn check_targets_section(
        &mut self,
        ui: &mut egui::Ui,
        targets: &mut Vec<i64>,
        which: &str,
        max: usize,
        running: bool,
    ) -> Option<TargetAction> {
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            ui.heading("① 調べる通信");
            ui.strong(format!("登録 {} 件", targets.len())).on_hover_text(format!("最大 {max} 件。登録しただけでは送信しません"));
            if !targets.is_empty() && ui.add_enabled(!running, egui::Button::new("登録をすべて外す")).on_hover_text("ログの通信は削除しません").clicked() {
                targets.clear();
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("「ログ」を開いて追加する").clicked() {
                action = Some(TargetAction::OpenLog);
            }
            ui.label(format!("「ログ」で条件を指定し、一覧の上の「{which}に追加」で登録します。行の右クリックでも登録できます。"));
        });
        if targets.is_empty() {
            ui.colored_label(super::style::yellow(ui), "まだ登録がありません。");
        } else {
            let mut remove = None;
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
            let reader = self.reader.as_ref();
            let cache = &mut self.history.cache;
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical().id_salt(("check_targets", which)).max_height(150.0).auto_shrink([false, true]).show_rows(
                    ui,
                    row_h,
                    targets.len(),
                    |ui, range| {
                        for i in range {
                            let id = targets[i];
                            if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(id)
                                && let Some(s) = reader.and_then(|r| r.summary(id).ok().flatten())
                            {
                                e.insert(s);
                            }
                            ui.horizontal(|ui| {
                                if ui.add_enabled(!running, egui::Button::new("外す").small()).clicked() {
                                    remove = Some(i);
                                }
                                let text = match cache.get(&id) {
                                    Some(s) => format!("#{id}  {}  {}{}", s.method, s.host, s.target),
                                    None => format!("#{id}  （削除された通信）"),
                                };
                                if ui.add(egui::Button::selectable(false, RichText::new(&text).monospace()).truncate()).on_hover_text("クリックで詳細を表示").clicked() {
                                    action = Some(TargetAction::Show(id));
                                }
                                if let Some(code) = cache.get(&id).and_then(|s| s.status) {
                                    ui.label(RichText::new(code.to_string()).color(status_color(code)));
                                }
                            });
                        }
                    },
                );
            });
            if let Some(i) = remove {
                targets.remove(i);
            }
        }
        action
    }

    /// `check_targets_section` の操作を反映する。詳細を出した通信を返す。
    pub(super) fn apply_target_action(&mut self, action: TargetAction) -> Option<i64> {
        match action {
            TargetAction::OpenLog => {
                self.tab = super::Tab::History;
                None
            }
            TargetAction::Show(id) => {
                self.select_flow(id);
                Some(id)
            }
        }
    }
}
