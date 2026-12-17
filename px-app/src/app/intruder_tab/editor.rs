//! 連続送信の置換位置とリストの編集。

use std::ops::Range;

use egui::RichText;
use px_proxy::intruder::payload_positions;

use super::{IntruderConfig, PayloadSet};
use crate::app::codec_window::show_keeping_selection;
use crate::app::split_pane;
use crate::app::style::RED;
use crate::params;

/// 文字位置を UTF-8 のバイト範囲へ変換してから囲む。既存のマーカーとの入れ子は作らない。
pub(super) fn mark_selection(text: &mut String, chars: Range<usize>) -> Result<(), String> {
    let start = text.char_indices().nth(chars.start).map_or(text.len(), |(i, _)| i);
    let end = text.char_indices().nth(chars.end).map_or(text.len(), |(i, _)| i);
    let range = start..end;
    if payload_positions(text)?.iter().any(|p| p.start < range.end && range.start < p.end || p.start < start && start < p.end) {
        return Err("既存の置換位置には重ねられません。先に § をクリアしてください".into());
    }
    text.insert(end, '§');
    text.insert(start, '§');
    Ok(())
}

pub(super) fn mark_parameter_values(text: &mut String) {
    *text = text.replace('§', "");
    let parsed = params::Params::parse(text);
    let ranges: Vec<_> = parsed.groups.iter().flat_map(|g| &g.params).filter_map(|p| p.value.clone()).collect();
    for range in ranges.into_iter().rev() {
        text.insert(range.end, '§');
        text.insert(range.start, '§');
    }
}

pub(super) fn position_editor(ui: &mut egui::Ui, config: &mut IntruderConfig, error: &mut Option<String>) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("選択範囲を § で囲む").clicked() {
            let id = egui::Id::new(("text_edit", "intruder_request"));
            let range = egui::text_edit::TextEditState::load(ui.ctx(), id).and_then(|s| s.cursor.char_range());
            if let Some(range) = range {
                let selection = range.as_sorted_char_range();
                *error = mark_selection(&mut config.text, selection.start.0..selection.end.0).err();
            } else {
                *error = Some("Request 内で置換する範囲を選択してください".into());
            }
        }
        if ui.button("パラメータを自動指定").on_hover_text("Query・Cookie・form の値をすべて囲みます").clicked()
        {
            mark_parameter_values(&mut config.text);
        }
        if ui.button("§ をクリア").clicked() {
            config.text = config.text.replace('§', "");
        }
        ui.label(RichText::new("例: id=§123§。空の位置は §§").weak());
    });
    if let Some(body) = &config.binary_body {
        ui.label(format!("Body はバイナリ（{} bytes）。そのまま送信します", body.len()));
    }
    egui::ScrollArea::both().id_salt("intruder_request_scroll").auto_shrink(false).show(ui, |ui| {
        let edit = egui::TextEdit::multiline(&mut config.text)
            .font(egui::TextStyle::Monospace)
            .code_editor()
            .desired_width(f32::INFINITY)
            .desired_rows(30);
        show_keeping_selection(ui, "intruder_request", edit);
    });
}

pub(super) fn payload_editor(ui: &mut egui::Ui, config: &mut IntruderConfig, selected: &mut usize, error: &mut Option<String>) {
    let required = config.required_sets();
    config.sets.resize_with(required.max(config.sets.len()), PayloadSet::default);
    *selected = (*selected).min(required - 1);
    split_pane::columns(ui, "intruder_payloads", |cols| {
        cols[0].strong("ペイロードセット");
        egui::ScrollArea::vertical().id_salt("intruder_sets").show(&mut cols[0], |ui| {
            for n in 0..required {
                let label = if config.kind.separate_sets() {
                    format!("位置 {}（{} 件）", n + 1, config.sets[n].len())
                } else {
                    format!("共通リスト（{} 件）", config.sets[n].len())
                };
                ui.selectable_value(selected, n, label);
            }
        });
        let ui = &mut cols[1];
        let set = &mut config.sets[*selected];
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
        egui::ScrollArea::both().id_salt(("intruder_payload_values", *selected)).auto_shrink(false).show(ui, |ui| {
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

pub(super) fn analysis_editor(ui: &mut egui::Ui, config: &mut IntruderConfig) {
    egui::ScrollArea::vertical().id_salt("intruder_analysis").auto_shrink(false).show(ui, |ui| {
        ui.set_max_width(900.0);
        ui.checkbox(&mut config.send_baseline, "最初に元のリクエストを送り、応答を比べる基準にする")
            .on_hover_text("2 回送り、毎回変わる部分（時刻・トークンなど）の量を見積もって差から除きます");
        ui.label(
            RichText::new("ステータスが変わったもの、本文の一致率が低いもの、基準に無いパッシブチェックの検出があるものを「要確認」にします。ペイロードの記号がエスケープされずに応答へ現れたものは、基準が無くても「要確認」にします。")
                .weak(),
        );
        ui.add_space(10.0);
        ui.strong("応答に含まれるかを調べる文字列（1 行に 1 つ）");
        ui.checkbox(&mut config.rules.regex, "正規表現として扱う").on_hover_text("オフのときは、大文字小文字を区別しません");
        ui.add(
            egui::TextEdit::multiline(&mut config.rules.patterns)
                .hint_text("SQL syntax\nStack trace")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(6),
        );
        ui.label(RichText::new("ヘッダと Body（展開後）を調べ、基準の応答には無いものが一致したら「要確認」にします。").weak());
        ui.add_space(10.0);
        ui.strong("値を抜き出す正規表現");
        ui.add(
            egui::TextEdit::singleline(&mut config.rules.extract)
                .hint_text("\"email\":\"([^\"]+)\"")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY),
        );
        ui.label(RichText::new("() があれば最初のグループ、無ければ全体を結果の表に出します。").weak());
        if let Err(e) = config.rules.compile() {
            ui.colored_label(RED, e);
        }
    });
}
