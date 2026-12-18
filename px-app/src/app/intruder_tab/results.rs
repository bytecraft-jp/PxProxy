//! 連続送信の結果の並べ替え、絞り込み、一覧表示。

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_proxy::intruder::AttackResult;
use px_proxy::response_analysis::{Reflection, ResponseAnalysis, ResponseDifference};

use super::{IntruderState, PxApp, ResultSort, Tab};
use crate::app::style::{RED, status_color, yellow};

impl IntruderState {
    fn refresh_result_order(&mut self) {
        if !self.order_dirty {
            return;
        }
        let query = self.filter.to_lowercase();
        let rows = &self.history.view.as_ref().unwrap_or(&self.data).results;
        self.order = (0..rows.len())
            .filter(|&i| {
                let result = &rows[i];
                (!self.errors_only || result.error.is_some())
                    && (!self.review_only || result.analysis.as_ref().is_some_and(|a| a.needs_review))
                    && (query.is_empty()
                        || payload_label(result).to_lowercase().contains(&query)
                        || result.status.is_some_and(|s| s.to_string().contains(&query))
                        || result.analysis.as_ref().is_some_and(|a| notes_label(a).to_lowercase().contains(&query))
                        || result.error.as_ref().is_some_and(|e| e.to_lowercase().contains(&query)))
            })
            .collect();
        self.order.sort_by(|&a, &b| {
            let (a, b) = (&rows[a], &rows[b]);
            let order = match self.sort {
                ResultSort::Number => a.number.cmp(&b.number),
                ResultSort::Status => a.status.cmp(&b.status),
                ResultSort::Length => a.response_len.cmp(&b.response_len),
                ResultSort::Duration => a.duration_us.cmp(&b.duration_us),
                ResultSort::Similarity => similarity(a).cmp(&similarity(b)),
            }
            .then(a.number.cmp(&b.number));
            if self.descending { order.reverse() } else { order }
        });
        self.order_dirty = false;
    }
}

fn payload_label(result: &AttackResult) -> String {
    result.payloads.iter().map(|(p, value)| format!("{p}: {value}")).collect::<Vec<_>>().join(" | ")
}

fn similarity(result: &AttackResult) -> Option<u8> {
    result.analysis.as_ref()?.difference.as_ref().map(|d| d.similarity)
}

fn difference_label(d: &ResponseDifference) -> String {
    format!("{}% ({:+})", d.similarity, d.length_delta)
}

fn reflection_label(r: &Reflection) -> String {
    match (r.raw.is_empty(), r.escaped.is_empty()) {
        (true, true) => "あり（記号なし）".into(),
        (true, false) => "エスケープ済み".into(),
        (false, true) => format!("そのまま {}", r.raw),
        (false, false) => format!("そのまま {} / エスケープ {}", r.raw, r.escaped),
    }
}

/// 一致・抜き出し・検出をまとめた表示。
fn notes_label(a: &ResponseAnalysis) -> String {
    [("一致", &a.matches), ("抜き出し", &a.extracted), ("検出", &a.findings)]
        .into_iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(name, values)| format!("{name}: {}", values.join(", ")))
        .collect::<Vec<_>>()
        .join(" / ")
}

impl PxApp {
    pub(super) fn intruder_results(&mut self, ui: &mut egui::Ui) {
        let intruder = &mut self.intruder;
        intruder.refresh_result_order();
        let displayed = intruder.history.view.as_ref().unwrap_or(&intruder.data);
        let mut copy = false;
        let mut har = false;
        let mut clicked = None;
        ui.horizontal_wrapped(|ui| {
            intruder.order_dirty |= ui
                .add(
                    egui::TextEdit::singleline(&mut intruder.filter)
                        .hint_text("ペイロード・Status・判定・エラーで絞り込み")
                        .desired_width(290.0),
                )
                .changed();
            intruder.order_dirty |= ui.checkbox(&mut intruder.errors_only, "通信エラーのみ").changed();
            intruder.order_dirty |= ui
                .checkbox(&mut intruder.review_only, "要確認のみ")
                .on_hover_text("基準の応答と違う・記号がそのまま反射した・指定した文字列と一致した・新しい検出があるもの")
                .changed();
            ui.label(format!("{} 件", intruder.order.len()));
            copy = ui.button("表をコピー").clicked();
            har = ui.button("HAR に保存…").clicked();
        });
        if let Some(b) = &displayed.baseline {
            ui.horizontal(|ui| {
                let status = b.status.map_or("ERR".into(), |s| s.to_string());
                let label = format!("基準（元のリクエスト）: {status}  {} bytes  {:.1} ms", b.response_len, b.duration_us as f64 / 1000.0);
                if ui.selectable_label(intruder.selected_number == Some(0), label).clicked() {
                    clicked = Some((0, b.flow_id));
                }
                if let Some(e) = &b.error {
                    ui.colored_label(RED, format!("{e}（差は調べません）"));
                }
            });
        }
        if copy {
            let mut text = "#\tPayload\tStatus\tLength\tms\t要確認\t基準との一致\t反射\t判定\tError\n".to_string();
            for &index in &intruder.order {
                let result = &displayed.results[index];
                let analysis = result.analysis.clone().unwrap_or_default();
                let clean = |s: String| s.replace('\t', "\\t").replace('\r', "\\r").replace('\n', "\\n");
                text.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    result.number,
                    clean(payload_label(result)),
                    result.status.map_or(String::new(), |s| s.to_string()),
                    result.response_len,
                    result.duration_us / 1000,
                    if analysis.needs_review { "○" } else { "" },
                    analysis.difference.as_ref().map(difference_label).unwrap_or_default(),
                    analysis.reflection.as_ref().map(reflection_label).unwrap_or_default(),
                    clean(notes_label(&analysis)),
                    clean(result.error.clone().unwrap_or_default())
                ));
            }
            ui.ctx().copy_text(text);
        }
        let mut repeater = None;
        let mut comparer = None;
        let mut history = None;
        ui.style_mut().interaction.selectable_labels = false;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        TableBuilder::new(ui)
            .id_salt("intruder_results")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(60.0))
            .column(Column::initial(320.0).clip(true))
            .column(Column::exact(64.0))
            .column(Column::exact(88.0))
            .column(Column::exact(80.0))
            .column(Column::exact(110.0))
            .column(Column::initial(170.0).clip(true))
            .column(Column::initial(220.0).clip(true))
            .column(Column::remainder().at_least(100.0).clip(true))
            .header(row_h, |mut header| {
                for (name, sort) in [
                    ("#", Some(ResultSort::Number)),
                    ("Payload", None),
                    ("Status", Some(ResultSort::Status)),
                    ("Length", Some(ResultSort::Length)),
                    ("ms", Some(ResultSort::Duration)),
                    ("基準との一致", Some(ResultSort::Similarity)),
                    ("反射", None),
                    ("一致・抜き出し・検出", None),
                    ("Error", None),
                ] {
                    header.col(|ui| {
                        if let Some(sort) = sort {
                            let arrow = if intruder.sort == sort { if intruder.descending { " ▼" } else { " ▲" } } else { "" };
                            if ui.button(format!("{name}{arrow}")).clicked() {
                                intruder.descending = intruder.sort == sort && !intruder.descending;
                                intruder.sort = sort;
                                intruder.order_dirty = true;
                            }
                        } else {
                            ui.strong(name);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, intruder.order.len(), |mut row| {
                    let result = &displayed.results[intruder.order[row.index()]];
                    row.set_selected(intruder.selected_number == Some(result.number));
                    let analysis = result.analysis.as_ref();
                    row.col(|ui| {
                        if analysis.is_some_and(|a| a.needs_review) {
                            ui.label(RichText::new(format!("● {}", result.number)).color(yellow(ui))).on_hover_text("要確認");
                        } else {
                            ui.label(result.number.to_string());
                        }
                    });
                    row.col(|ui| {
                        let label = payload_label(result);
                        ui.add(egui::Label::new(&label).truncate()).on_hover_text(label);
                    });
                    row.col(|ui| {
                        match result.status {
                            Some(code) => ui.label(RichText::new(code.to_string()).color(status_color(code))),
                            None => ui.label(RichText::new("ERR").color(RED)),
                        };
                    });
                    row.col(|ui| {
                        ui.label(result.response_len.to_string());
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}", result.duration_us as f64 / 1000.0));
                    });
                    row.col(|ui| {
                        if let Some(d) = analysis.and_then(|a| a.difference.as_ref()) {
                            ui.label(difference_label(d)).on_hover_text("本文の一致率と、長さの差（bytes）");
                        }
                    });
                    row.col(|ui| {
                        if let Some(r) = analysis.and_then(|a| a.reflection.as_ref()) {
                            let label = reflection_label(r);
                            let text = if r.raw.is_empty() { RichText::new(&label) } else { RichText::new(&label).color(yellow(ui)) };
                            ui.add(egui::Label::new(text).truncate()).on_hover_text(label);
                        }
                    });
                    row.col(|ui| {
                        if let Some(a) = analysis {
                            let label = notes_label(a);
                            ui.add(egui::Label::new(&label).truncate()).on_hover_text(label);
                        }
                    });
                    row.col(|ui| {
                        if let Some(e) = &result.error {
                            ui.add(egui::Label::new(RichText::new(e).color(RED)).truncate()).on_hover_text(e);
                        }
                    });
                    let response = row.response();
                    if response.clicked() {
                        clicked = Some((result.number, result.flow_id));
                    }
                    response.context_menu(|ui| {
                        if let Some(id) = result.flow_id {
                            if ui.button("再送信で開く").clicked() {
                                repeater = Some(id);
                            }
                            if ui.button("データ比較に追加").clicked() {
                                comparer = Some(id);
                            }
                            if ui.button("ログで表示").clicked() {
                                history = Some(id);
                            }
                        }
                    });
                });
            });
        if let Some((number, id)) = clicked {
            intruder.selected_number = Some(number);
            intruder.selected_flow = id;
            self.forget_detail_images();
            self.detail = None;
            self.selected_flow_id = None;
            if let Some(id) = id {
                self.select_flow(id);
            }
        }
        if let Some(id) = repeater {
            self.send_to_repeater(id);
        }
        if let Some(id) = comparer {
            self.send_to_comparer(id);
        }
        if let Some(id) = history {
            self.tab = Tab::History;
            self.select_flow(id);
        }
        if har {
            let rows = &self.intruder.history.view.as_ref().unwrap_or(&self.intruder.data).results;
            let ids = self.intruder.order.iter().filter_map(|&n| rows[n].flow_id).collect();
            self.menu_export_har(ids);
        }
    }
}
