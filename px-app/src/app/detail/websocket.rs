//! WebSocket のメッセージ一覧と選択したメッセージの表示。

use egui::{Align, Color32, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_store::WsMessage;

use super::{Selection, selection_menu, show_keeping_selection, split_pane, yellow};
use crate::{display_format, pretty_print};
use crate::app::style::GREEN;

/// WebSocket のメッセージ一覧と、選んだメッセージの中身。
pub(super) struct WsView {
    pub(super) messages: Vec<WsMessage>,
    pub(super) last_id: i64,
    selected: Option<usize>,
    /// 選んだメッセージの表示用テキスト (位置, テキスト)
    shown: Option<(usize, String)>,
    /// 新しいメッセージが来たら末尾を表示する
    follow: bool,
    direction: Option<bool>,
    opcode: Option<u8>,
    keyword: String,
    visible: Vec<usize>,
    indexed: usize,
}

/// 一覧に出す中身の長さ
const WS_PREVIEW: usize = 160;
/// メッセージの中身の表示上限
const WS_MAX_SHOWN: usize = 512 * 1024;

impl WsView {
    pub(super) fn new(messages: Vec<WsMessage>) -> Self {
        let mut v = Self { messages: Vec::new(), last_id: 0, selected: None, shown: None, follow: true, direction:None, opcode:None, keyword:String::new(), visible:vec![], indexed:0 };
        v.append(messages);
        v
    }

    pub(super) fn append(&mut self, more: Vec<WsMessage>) {
        if let Some(m) = more.last() {
            self.last_id = m.id;
        }
        self.messages.extend(more);
    }

    fn refresh_filter(&mut self, reset: bool) {
        if reset {
            self.visible.clear();
            self.indexed = 0;
            self.selected = None;
            self.shown = None;
        }
        for i in self.indexed..self.messages.len() {
            let m = &self.messages[i];
            if self.direction.is_none_or(|v| v == m.from_client)
                && self.opcode.is_none_or(|v| v == m.opcode)
                && (self.keyword.is_empty() || String::from_utf8_lossy(&m.data).contains(&self.keyword)) {
                self.visible.push(i);
            }
        }
        self.indexed = self.messages.len();
    }

    fn text_of(m: &WsMessage) -> String {
        if m.opcode == WsMessage::BINARY || std::str::from_utf8(&m.data).is_err() {
            let mut out = String::new();
            let shown = &m.data[..m.data.len().min(64 * 1024)];
            display_format::hexdump(&mut out, shown);
            if m.data.len() > shown.len() {
                out.push_str(&format!("[... {} bytes 省略 ...]", m.data.len() - shown.len()));
            }
            return out;
        }
        let text = String::from_utf8_lossy(&m.data);
        let text = pretty_print::pretty_json(&text).unwrap_or_else(|| text.into_owned());
        px_store::truncate_str(&text, WS_MAX_SHOWN).to_string()
    }
}

fn ws_preview(m: &WsMessage) -> String {
    if m.data.is_empty() {
        return String::new();
    }
    match std::str::from_utf8(&m.data[..m.data.len().min(WS_PREVIEW * 4)]) {
        Ok(s) if m.opcode != WsMessage::BINARY => {
            s.chars().take(WS_PREVIEW).map(|c| if c.is_control() { ' ' } else { c }).collect()
        }
        _ => m.data.iter().take(32).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
    }
}

pub(super) fn ws_pane(ui: &mut egui::Ui, ws: &mut WsView, selection: &mut Option<Selection>) {
    let mut reset = false;
    ui.horizontal_wrapped(|ui| {
        for (dir,label) in [(None,"双方向"),(Some(true),"送信"),(Some(false),"受信")] {
            reset |= ui.selectable_value(&mut ws.direction,dir,label).changed();
        }
        ui.separator();
        for (op,label) in [(None,"全種類"),(Some(1),"テキスト"),(Some(2),"バイナリ"),(Some(9),"Ping"),(Some(10),"Pong"),(Some(8),"Close")] {
            reset |= ui.selectable_value(&mut ws.opcode,op,label).changed();
        }
        reset |= ui.add(egui::TextEdit::singleline(&mut ws.keyword).hint_text("本文で絞り込み").desired_width(170.)).changed();
    });
    ws.refresh_filter(reset);
    if ws.messages.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new("まだメッセージがありません（通信が続いている間は届いたものから表示します）").weak())
        });
        return;
    }
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
    let mut clicked = None;
    split_pane::columns(ui, "ws", |cols| {
        let ui = &mut cols[0];
        ui.horizontal(|ui| {
            ui.strong(format!("メッセージ {} / {} 件", ws.visible.len(), ws.messages.len()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.checkbox(&mut ws.follow, "末尾に追従"));
        });
        ui.style_mut().interaction.selectable_labels = false;
        TableBuilder::new(ui)
            .id_salt("ws_messages")
            .striped(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .stick_to_bottom(ws.follow)
            .column(Column::exact(28.0))
            .column(Column::exact(96.0))
            .column(Column::exact(52.0))
            .column(Column::exact(60.0))
            .column(Column::remainder().clip(true))
            .header(row_h, |mut h| {
                for t in ["", "時刻", "種類", "長さ", "内容"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, ws.visible.len(), |mut row| {
                    let i = ws.visible[row.index()];
                    let m = &ws.messages[i];
                    row.set_selected(ws.selected == Some(i));
                    row.col(|ui| {
                        let (arrow, color, tip) = if m.from_client {
                            ("↑", GREEN, "クライアント → サーバ")
                        } else {
                            ("↓", Color32::from_rgb(100, 160, 240), "サーバ → クライアント")
                        };
                        ui.label(RichText::new(arrow).color(color).strong()).on_hover_text(tip);
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(display_format::format_clock(m.at_us)).weak());
                    });
                    row.col(|ui| {
                        ui.label(m.opcode_label());
                    });
                    row.col(|ui| {
                        ui.label(display_format::human_size(m.len as i64));
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(ws_preview(m)).monospace()).truncate());
                    });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });

        let ui = &mut cols[1];
        let Some(i) = ws.selected else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("メッセージを選ぶと中身を表示します").weak()));
            return;
        };
        let m = &ws.messages[i];
        if ws.shown.as_ref().is_none_or(|(at, _)| *at != i) {
            ws.shown = Some((i, WsView::text_of(m)));
        }
        let text = &ws.shown.as_ref().expect("set above").1;
        ui.horizontal_wrapped(|ui| {
            ui.strong(if m.from_client {
                "↑ クライアント → サーバ"
            } else {
                "↓ サーバ → クライアント"
            });
            ui.label(format!("{}  {} bytes  {}", m.opcode_label(), m.len, display_format::format_datetime(m.at_us)));
            if m.len > m.data.len() as u64 {
                ui.label(
                    RichText::new(format!("（先頭 {} のみ記録）", display_format::human_size(m.data.len() as i64))).color(yellow(ui)),
                );
            }
            if ui.small_button("コピー").clicked() {
                ui.ctx().copy_text(text.clone());
            }
        });
        egui::ScrollArea::both().id_salt(("ws_body", i)).auto_shrink(false).show(ui, |ui| {
            let mut shown = text.as_str();
            let edit = egui::TextEdit::multiline(&mut shown)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .code_editor();
            let out = show_keeping_selection(ui, ("ws_body", i), edit);
            selection_menu(&out, shown, None, selection);
        });
    });
    if let Some(i) = clicked {
        ws.selected = Some(i);
        ws.follow = false;
    }
}

#[test]
fn filtering_keeps_original_indices_when_more_arrive() {
    let message = |id,from_client| WsMessage {
        id, flow_id: 1, at_us: 1, from_client, opcode: WsMessage::TEXT, len: 2, data: b"ok".to_vec(),
    };
    let mut view = WsView::new(vec![message(1,true),message(2,false)]);
    view.direction = Some(false);
    view.keyword = "ok".into();
    view.refresh_filter(true);
    assert_eq!(view.visible,[1]);
    view.append(vec![message(3,false)]);
    view.refresh_filter(false);
    assert_eq!(view.visible,[1,2]);
    view.opcode = Some(WsMessage::BINARY);
    view.refresh_filter(true);
    assert!(view.visible.is_empty());
}
