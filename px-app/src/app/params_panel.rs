//! Repeater / Intercept の編集欄に添えるパラメータの表（Query・Cookie・form の Body）。
//! 表は編集欄のテキストから毎回読み直し、入力したセルの範囲だけをテキストに書き戻す。

use egui::RichText;

use super::codec_window::{EditTarget, Selection};
use crate::params::{self, Encoding, Field, Kind, Params};

/// 表の状態（Repeater と Intercept で共通）。
pub(super) struct ParamsPanel {
    /// 表を出すか
    pub(super) open: bool,
    encoding: Encoding,
    editing: Option<CellEdit>,
    /// 足したパラメータの名前の欄へ、次の描画でフォーカスを移す
    focus: Option<(EditTarget, Kind)>,
}

impl Default for ParamsPanel {
    fn default() -> Self {
        Self { open: true, encoding: Encoding::default(), editing: None, focus: None }
    }
}

/// 入力中のセル。フォーカスがある間は、書き戻した値を読み直さずにこの文字列を見せる
/// （エンコードした値をデコードし直して見せると、入力中に表記やカーソルがずれるため）。
struct CellEdit {
    at: EditTarget,
    kind: Kind,
    index: usize,
    field: Field,
    buf: String,
    /// 生の値として見せていたか（書き込むときにエンコードしない）
    raw: bool,
}

/// 表の操作の結果。
#[derive(Default)]
pub(super) struct ParamsOutput {
    /// テキストを書き換えた
    pub(super) changed: bool,
    /// 右クリックの「デコード…」が選ばれた（`selection` に値を入れてある）
    pub(super) open_codec: bool,
}

enum Op {
    Set { kind: Kind, index: usize, field: Field, new: String },
    Remove { kind: Kind, index: usize },
    Add(Kind),
}

/// `text`（編集欄のリクエスト）のパラメータを表で見せ、編集を書き戻す。
pub(super) fn params_ui(
    ui: &mut egui::Ui,
    text: &mut String,
    at: EditTarget,
    state: &mut ParamsPanel,
    selection: &mut Option<Selection>,
) -> ParamsOutput {
    let parsed = Params::parse(text);
    let mut out = ParamsOutput::default();
    let mut op = None;
    ui.horizontal(|ui| {
        ui.strong("パラメータ");
        ui.separator();
        ui.label("エンコード").on_hover_text(
            "表で入力した値を書き込むときのエンコード。\n\
             最小限: & = # % + 空白・改行・非 ASCII だけ %XX にし、' や < などはそのまま送ります。\n\
             Cookie は決まったエンコードが無いので、表示は常に生の値で、; と改行だけ %XX にします",
        );
        egui::ComboBox::from_id_salt("params_encoding").selected_text(state.encoding.label()).show_ui(ui, |ui| {
            for e in Encoding::ALL {
                ui.selectable_value(&mut state.encoding, e, e.label());
            }
        });
    });
    egui::ScrollArea::vertical().id_salt(("params", at)).auto_shrink(false).show(ui, |ui| {
        for kind in Kind::ALL {
            if kind == Kind::Form && !parsed.can_add(Kind::Form) {
                continue;
            }
            let rows: Vec<_> = parsed.of(kind).map(|(_, p)| p).collect();
            ui.horizontal(|ui| {
                ui.label(RichText::new(kind.label()).strong());
                ui.label(RichText::new(rows.len().to_string()).weak());
                let add = ui
                    .add_enabled(parsed.can_add(kind), egui::Button::new("＋").small())
                    .on_hover_text("空のパラメータを末尾に足します");
                if add.clicked() {
                    op = Some(Op::Add(kind));
                }
            });
            if rows.is_empty() {
                ui.label(RichText::new("なし").weak());
            }
            let spacing = ui.spacing().item_spacing.x;
            let avail = ui.available_width();
            let name_w = (avail * 0.3).clamp(80.0, 220.0);
            let value_w = (avail - name_w - spacing * 3.0 - 24.0).max(60.0);
            let height = ui.spacing().interact_size.y;
            for (index, p) in rows.iter().enumerate() {
                ui.horizontal(|ui| {
                    for (field, width) in [(Field::Name, name_w), (Field::Value, value_w)] {
                        let raw = p.raw(text, field);
                        let editing = state
                            .editing
                            .as_ref()
                            .filter(|e| e.at == at && e.kind == kind && e.index == index && e.field == field);
                        let is_editing = editing.is_some();
                        let (mut s, shown_raw) = match editing {
                            Some(e) => (e.buf.clone(), e.raw),
                            None => params::display(kind, raw, state.encoding),
                        };
                        let mut edit = egui::TextEdit::singleline(&mut s)
                            .id(egui::Id::new(("param_cell", at, kind, index, field)))
                            .font(egui::TextStyle::Monospace)
                            .vertical_align(egui::Align::Center)
                            .desired_width(width);
                        if field == Field::Value && p.value.is_none() {
                            edit = edit.hint_text("（= なし）");
                        }
                        // 幅を指定どおりにする（ただの add では中身の長さで縮む）
                        let resp = ui.add_sized([width, height], edit);
                        if field == Field::Name && index + 1 == rows.len() && state.focus == Some((at, kind)) {
                            resp.request_focus();
                            state.focus = None;
                        }
                        if resp.changed() {
                            let new = params::encode(kind, field, &s, state.encoding, shown_raw);
                            op = Some(Op::Set { kind, index, field, new });
                            state.editing = Some(CellEdit { at, kind, index, field, buf: s.clone(), raw: shown_raw });
                        } else if is_editing && !resp.has_focus() {
                            state.editing = None;
                        }
                        let range = match field {
                            Field::Name => Some(p.name.clone()),
                            Field::Value => p.value.clone(),
                        };
                        resp.context_menu(|ui| {
                            if ui.add_enabled(range.is_some(), egui::Button::new("デコード…")).clicked() {
                                *selection = Some(Selection { text: raw.to_owned(), edit: range.clone().map(|r| (at, r)) });
                                out.open_codec = true;
                                ui.close();
                            }
                        });
                        if shown_raw && kind != Kind::Cookie && state.encoding != Encoding::Raw {
                            resp.on_hover_text("不正な % や UTF-8 にならない値なので、デコードせず生のまま表示しています（書き込みもそのまま）");
                        } else if raw != s {
                            resp.on_hover_text(format!("送る値: {raw}"));
                        }
                    }
                    if ui.small_button("×").on_hover_text("このパラメータを消す").clicked() {
                        op = Some(Op::Remove { kind, index });
                    }
                });
            }
            ui.add_space(6.0);
        }
    });

    match op {
        Some(Op::Set { kind, index, field, new }) => {
            if let Some((g, i)) = parsed.nth(kind, index) {
                params::set(text, &g.params[i], field, &new);
                out.changed = true;
            }
        }
        Some(Op::Remove { kind, index }) => {
            if let Some((g, i)) = parsed.nth(kind, index) {
                params::remove(text, g, i);
                state.editing = None;
                out.changed = true;
            }
        }
        Some(Op::Add(kind)) if params::add(text, kind) => {
            state.editing = None;
            state.focus = Some((at, kind));
            out.changed = true;
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod gui_tests {
    use egui::accesskit::Role;
    use egui_kittest::kittest::Queryable;
    use egui_kittest::{Harness, Node};

    use super::*;

    struct State {
        text: String,
        panel: ParamsPanel,
        selection: Option<Selection>,
        codec: bool,
    }

    fn harness(text: &str) -> Harness<'static, State> {
        let state = State { text: text.into(), panel: ParamsPanel::default(), selection: None, codec: false };
        Harness::builder().with_size([600.0, 400.0]).build_ui_state(
            |ui, s: &mut State| {
                let out = params_ui(ui, &mut s.text, EditTarget::Repeater(1), &mut s.panel, &mut s.selection);
                s.codec |= out.open_codec;
            },
            state,
        )
    }

    /// 表示が `value` の入力欄
    fn cell<'a>(h: &'a Harness<'_, State>, value: &'a str) -> Node<'a> {
        h.get_by(|n| n.role() == Role::TextInput && n.value().as_deref() == Some(value))
    }

    fn query_value(text: &str) -> String {
        let p = Params::parse(text);
        p.of(Kind::Query).next().map(|(_, p)| p.raw(text, Field::Value).to_owned()).unwrap_or_default()
    }

    #[test]
    fn typed_value_is_encoded_into_text() {
        let mut h = harness("GET /s?q=a%20b HTTP/1.1\nHost: h\nCookie: s=QUJD+/=\n\n");
        h.run();
        // Query はデコードして、Cookie は生のまま見せる
        cell(&h, "QUJD+/=");
        cell(&h, "a b").focus();
        h.run();
        cell(&h, "a b").type_text("&x");
        h.run();
        let raw = query_value(&h.state().text);
        assert!(raw.contains("%26x"), "& はエンコードして書く: {raw}");
        let shown = params::display(Kind::Query, &raw, Encoding::Minimal).0;
        assert!(shown.contains("&x"));
        cell(&h, &shown);
        assert!(h.state().text.ends_with(" HTTP/1.1\nHost: h\nCookie: s=QUJD+/=\n\n"), "他は変えない: {}", h.state().text);
    }

    #[test]
    fn add_focuses_new_row_and_remove_deletes() {
        let mut h = harness("GET /s?q=1 HTTP/1.1\nHost: h\n\n");
        h.run();
        // 先頭の「＋」は Query
        h.get_all_by_label("＋").next().unwrap().click();
        h.run();
        assert!(h.state().text.starts_with("GET /s?q=1&= HTTP/1.1"), "{}", h.state().text);
        let focused = h.get_all_by_role(Role::TextInput).find(|n| n.is_focused()).expect("足した行の名前にフォーカス");
        focused.type_text("n");
        h.run();
        assert!(h.state().text.starts_with("GET /s?q=1&n= HTTP/1.1"), "{}", h.state().text);

        h.get_all_by_label("×").next().unwrap().click();
        h.run();
        assert!(h.state().text.starts_with("GET /s?n= HTTP/1.1"), "{}", h.state().text);

        // Cookie ヘッダが無ければ行ごと足す
        h.get_all_by_label("＋").nth(1).unwrap().click();
        h.run();
        assert_eq!(h.state().text, "GET /s?n= HTTP/1.1\nHost: h\nCookie: =\n\n");
    }

    #[test]
    fn context_menu_opens_codec_on_raw_value() {
        let mut h = harness("GET /s HTTP/1.1\nCookie: s=QUJD\n\n");
        h.run();
        cell(&h, "QUJD").click_secondary();
        h.run();
        h.get_by_label("デコード…").click();
        h.run();
        assert!(h.state().codec);
        let s = h.state().selection.clone().unwrap();
        assert_eq!(s.text, "QUJD");
        let (at, range) = s.edit.unwrap();
        assert_eq!(at, EditTarget::Repeater(1));
        assert_eq!(&h.state().text[range], "QUJD", "置き換え先は編集欄の値の範囲");
    }
}
