//! ログ、集計、検出の各行で共通の操作。テーブルの描画が終わってから選択を反映する。

use super::PxApp;
use super::copy_save::{self, CopyAs};
use super::session_settings::SessionUse;

pub(super) enum FlowAction {
    Repeater(i64),
    Intruder(i64),
    Compare(i64),
    AccessCheck(i64),
    ActiveCheck(i64),
    Session(i64, SessionUse),
    Copy(i64, CopyAs),
}

pub(super) enum MenuContext {
    History,
    RelatedFlow,
}

pub(super) fn flow_menu(ui: &mut egui::Ui, id: i64, context: MenuContext) -> Option<FlowAction> {
    let history = matches!(context, MenuContext::History);
    let open = ui.button(if history { "再送信で開く (Ctrl+R)" } else { "再送信で開く" });
    let batch = ui.button("連続送信で開く");
    let compare = ui.button("データ比較に追加");
    let compare = if history { compare.on_hover_text("2 件追加すると差分を表示します") } else { compare };
    // ログでは、選択した複数の行をまとめて追加する項目を別に出す
    let access_check = !history && ui.button("権限チェックに追加").clicked();
    let active_check = !history && ui.button("能動チェックに追加").clicked();
    let mut session = None;
    ui.menu_button("セッション維持に使う", |ui| {
        if ui.button("ログインのリクエストに追加").clicked() {
            session = Some(SessionUse::Login);
        }
        if ui.button("送信のたびにトークンを取るリクエストにする").clicked() {
            session = Some(SessionUse::TokenPage);
        }
    });
    let mut copy = None;
    copy_save::copy_menu(ui, &mut copy);
    if open.clicked() {
        Some(FlowAction::Repeater(id))
    } else if batch.clicked() {
        Some(FlowAction::Intruder(id))
    } else if compare.clicked() {
        Some(FlowAction::Compare(id))
    } else if access_check {
        Some(FlowAction::AccessCheck(id))
    } else if active_check {
        Some(FlowAction::ActiveCheck(id))
    } else if let Some(purpose) = session {
        Some(FlowAction::Session(id, purpose))
    } else {
        copy.map(|format| FlowAction::Copy(id, format))
    }
}

impl FlowAction {
    pub(super) fn apply(self, app: &mut PxApp) {
        match self {
            Self::Repeater(id) => app.send_to_repeater(id),
            Self::Intruder(id) => app.send_to_intruder(id),
            Self::Compare(id) => app.send_to_comparer(id),
            Self::AccessCheck(id) => app.add_to_access_check(&[id]),
            Self::ActiveCheck(id) => app.add_to_active_check(&[id]),
            Self::Session(id, purpose) => app.use_for_session(id, purpose),
            Self::Copy(id, format) => app.copy_request(id, format),
        }
    }
}
