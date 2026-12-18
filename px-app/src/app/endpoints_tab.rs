//! 集計タブ: エンドポイント（メソッド + ホスト + ID をまとめたパス）ごとに、件数・ステータス・所要時間・
//! Response の長さを並べる。遅い API や時々エラーになる API を探す。行を選ぶと、その通信を下に一覧する。

use std::cmp::Reverse;
use std::time::{Duration, Instant};

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};

use super::flow_menu::{MenuContext, flow_menu};
use super::style::{GREEN, RED, status_color};
use super::PxApp;
use crate::endpoint_stats::{EndpointAggregate, EndpointKey, EndpointStats, STATUS_LABELS};
use crate::display_format;

/// 記録が続いている間に読み足す間隔
const RELOAD_INTERVAL: Duration = Duration::from_millis(500);

/// 並べ替えの基準。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SortBy {
    /// ホスト → パス → メソッド
    #[default]
    Path,
    Count,
    Errors,
    AvgMs,
    MaxMs,
    Length,
}

#[derive(Default)]
pub(super) struct EndpointsState {
    agg: EndpointAggregate,
    /// 記録が増えた（読み足しが要る）
    pub(super) dirty: bool,
    loaded_at: Option<Instant>,
    pub(super) in_scope_only: bool,
    /// Repeater / Intruder から送った通信も数える
    include_sent: bool,
    /// ホスト・パスの部分一致（大文字小文字無視）
    filter: String,
    coverage: Option<&'static str>,
    sort: SortBy,
    /// 降順か（`Path` 以外の既定は降順）
    desc: bool,
    /// 表示する行（絞り込み・並べ替え済み）。None なら作り直す
    rows: Option<Vec<EndpointKey>>,
    selected: Option<EndpointKey>,
}

impl EndpointsState {
    /// 全件を数え直す（削除・診断対象の変更・条件の変更の後）。
    pub(super) fn reset(&mut self) {
        self.agg = EndpointAggregate::default();
        self.rows = None;
        self.dirty = true;
        self.loaded_at = None;
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn has_selection(&self) -> bool {
        self.selected.is_some()
    }

    fn rows(&mut self) -> &[EndpointKey] {
        if self.rows.is_none() {
            let needle = self.filter.to_lowercase();
            let mut rows: Vec<(&EndpointKey, &EndpointStats)> = self
                .agg
                .groups
                .iter()
                .filter(|(k, _)| self.coverage.is_none_or(|v| self.agg.coverage(k) == v))
                .filter(|(k, _)| needle.is_empty() || k.host.to_lowercase().contains(&needle) || k.path.to_lowercase().contains(&needle))
                .collect();
            match self.sort {
                SortBy::Path => {}
                SortBy::Count => rows.sort_by_key(|(_, s)| Reverse(s.count())),
                SortBy::Errors => rows.sort_by_key(|(_, s)| Reverse(s.errors())),
                SortBy::AvgMs => rows.sort_by_key(|(_, s)| Reverse(s.avg_ms())),
                SortBy::MaxMs => rows.sort_by_key(|(_, s)| Reverse(s.max_ms())),
                SortBy::Length => rows.sort_by_key(|(_, s)| Reverse(s.len_max)),
            }
            let reverse = if self.sort == SortBy::Path { self.desc } else { !self.desc };
            if reverse {
                rows.reverse();
            }
            self.rows = Some(rows.into_iter().map(|(k, _)| k.clone()).collect());
        }
        self.rows.as_deref().unwrap_or_default()
    }
}

/// 表をタブ区切りにする（表計算ソフトに貼る用）。
fn to_tsv(rows: &[EndpointKey], agg: &EndpointAggregate) -> String {
    let mut out = String::from("Method\tURL\t網羅状況\t検出件数\t要確認通信数\t件数\t2xx\t3xx\t4xx\t5xx\tERR\t平均 ms\t最大 ms\tLength 最小\tLength 最大\tQuery のパラメータ\n");
    for k in rows {
        let Some(s) = agg.groups.get(k) else { continue };
        let st: Vec<String> = s.status.iter().map(u32::to_string).collect();
        let params: Vec<&str> = s.params.iter().map(String::as_str).collect();
        out.push_str(&format!(
            "{}\t{}{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            k.method,
            origin(k),
            k.path,
            agg.coverage(k),
            agg.findings(k).0,
            agg.findings(k).1,
            s.count(),
            st.join("\t"),
            s.avg_ms(),
            s.max_ms(),
            s.len_min,
            s.len_max,
            params.join(" ")
        ));
    }
    out
}

fn origin(k: &EndpointKey) -> String {
    px_store::url::origin(&k.scheme, &k.host, k.port)
}

impl PxApp {
    /// 表示中なら、記録が増えた分を（間隔を空けて）読み足す。
    pub(super) fn refresh_endpoints(&mut self, ctx: &egui::Context) {
        let e = &mut self.endpoints;
        if !e.dirty {
            return;
        }
        if let Some(at) = e.loaded_at
            && at.elapsed() < RELOAD_INTERVAL
        {
            ctx.request_repaint_after(RELOAD_INTERVAL.saturating_sub(at.elapsed()));
            return;
        }
        let Some(reader) = &self.reader else { return };
        e.dirty = false;
        e.loaded_at = Some(Instant::now());
        let end = reader.max_id().unwrap_or(e.agg.last_id);
        match reader.endpoint_rows_after(e.agg.last_id, e.in_scope_only) {
            Ok(rows) => {
                if !rows.is_empty() {
                    e.agg.add(&rows, e.include_sent);
                    e.rows = None;
                }
                e.agg.last_id = e.agg.last_id.max(end);
                match reader.passive_upto().and_then(|v| {
                    let upto = v.min(e.agg.last_id);
                    reader.finding_counts_between(e.agg.checked_until, upto).map(|ids| (ids, upto))
                }) {
                    Ok((ids, upto)) => {
                        if !ids.is_empty() { e.rows = None; }
                        e.agg.update_flags(&ids, upto);
                    }
                    Err(err) => self.status_message = format!("網羅状況の取得に失敗: {err}"),
                }
            }
            Err(err) => self.status_message = format!("集計の読み込みに失敗: {err}"),
        }
    }

    pub(super) fn endpoints_table(&mut self, ui: &mut egui::Ui) {
        let e = &mut self.endpoints;
        let mut reset = false;
        let filter_before = e.filter.clone();
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::TextEdit::singleline(&mut e.filter).hint_text("🔍 ホスト / パス").desired_width(220.0));
            ui.separator();
            reset |= ui
                .toggle_value(&mut e.in_scope_only, "診断対象のみ")
                .on_hover_text("「診断対象 / ルール」タブで設定したホスト・パスの通信だけを数える")
                .changed();
            reset |= ui
                .toggle_value(&mut e.include_sent, "再送信・連続送信・権限チェックも数える")
                .on_hover_text("再送信・連続送信から送った通信も数える（既定ではブラウザなどからの通信だけ）")
                .changed();
            ui.separator();
            ui.label(RichText::new(format!("{} エンドポイント", e.agg.groups.len())).weak());

        });
        ui.label(
            RichText::new("パスの数字・UUID・長い 16 進や英数字の並びは {id} などにまとめます。見出しをクリックすると並べ替えます。")
                .small()
                .weak(),
        );
        if reset {
            e.reset();
            e.selected = None;
        }
        ui.horizontal_wrapped(|ui| {
            ui.strong("網羅状況");
            let prev = e.coverage;
            ui.selectable_value(&mut e.coverage, None, "すべて");
            for (label,n) in ["未実施", "実施済み", "要確認"].into_iter().zip(e.agg.coverage_counts) {
                ui.selectable_value(&mut e.coverage, Some(label), format!("{label} {n}"));
            }
            ui.weak("実施済み＝再送信等の履歴あり　要確認＝既存の検出あり（優先）");
            if prev != e.coverage || e.filter != filter_before { e.rows = None; }
        });

        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        ui.style_mut().interaction.selectable_labels = false;
        let mut clicked = None;
        let mut sort_by = None;
        let rows = e.rows().to_vec();
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("表示 {} 行 / 全 {} 行", rows.len(), e.agg.groups.len()));
            if ui.add_enabled(!rows.is_empty(), egui::Button::new("表示中の行をコピー"))
                .on_hover_text("表計算ソフトに貼り付けられるタブ区切り形式でコピーします").clicked()
            {
                ui.ctx().copy_text(to_tsv(&rows, &e.agg));
                self.status_message = format!("集計表の {} 行をコピーしました", rows.len());
            }
        });
        let (agg, selected, sort, desc) = (&e.agg, &e.selected, e.sort, e.desc);
        egui::ScrollArea::horizontal().id_salt("endpoints_h").auto_shrink(false).show(ui, |ui| {
            let mut table = TableBuilder::new(ui)
                .id_salt("endpoints")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(64.0))
                .column(Column::initial(220.0).clip(true))
                .column(Column::initial(340.0).clip(true))
                .column(Column::exact(82.0))
                .column(Column::exact(92.0))
                .column(Column::exact(52.0));
            for _ in STATUS_LABELS {
                table = table.column(Column::exact(40.0));
            }
            table
                .column(Column::exact(64.0))
                .column(Column::exact(64.0))
                .column(Column::exact(110.0))
                .column(Column::remainder().at_least(120.0).clip(true))
                .header(row_h, |mut h| {
                    let mut title = |h: &mut egui_extras::TableRow<'_, '_>, label: &str, by: Option<SortBy>| {
                        h.col(|ui| {
                            let arrow = match by {
                                Some(b) if b == sort => if desc { " ▼" } else { " ▲" },
                                _ => "",
                            };
                            let r = ui.add(egui::Label::new(RichText::new(format!("{label}{arrow}")).strong()).sense(egui::Sense::click()));
                            if let Some(b) = by
                                && r.clicked()
                            {
                                sort_by = Some(b);
                            }
                        });
                    };
                    title(&mut h, "Method", None);
                    title(&mut h, "Host", Some(SortBy::Path));
                    title(&mut h, "Path", Some(SortBy::Path));
                    title(&mut h, "網羅状況", None);
                    title(&mut h, "検出 / 通信", None);
                    title(&mut h, "件数", Some(SortBy::Count));
                    for (i, l) in STATUS_LABELS.into_iter().enumerate() {
                        title(&mut h, l, (i == 2).then_some(SortBy::Errors));
                    }
                    title(&mut h, "平均 ms", Some(SortBy::AvgMs));
                    title(&mut h, "最大 ms", Some(SortBy::MaxMs));
                    title(&mut h, "Length", Some(SortBy::Length));
                    title(&mut h, "Query のパラメータ", None);
                })
                .body(|body| {
                    body.rows(row_h, rows.len(), |mut row| {
                        let k = &rows[row.index()];
                        let Some(s) = agg.groups.get(k) else { return };
                        row.set_selected(selected.as_ref() == Some(k));
                        row.col(|ui| {
                            ui.label(&k.method);
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(origin(k)).truncate());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&k.path).truncate());
                        });
                        row.col(|ui| {
                            let label = agg.coverage(k);
                            let color = match label {
                                "要確認" => RED,
                                "実施済み" => GREEN,
                                _ => ui.visuals().weak_text_color(),
                            };
                            ui.colored_label(color, label);
                        });
                        row.col(|ui| {
                            let (n, flows) = agg.findings(k);
                            ui.label(format!("{n} / {flows}")).on_hover_text("検出件数 / 検出のある通信数（非表示の再送信等を含む）");
                        });
                        row.col(|ui| {
                            ui.label(s.count().to_string());
                        });
                        for (i, n) in s.status.iter().enumerate() {
                            row.col(|ui| {
                                if *n == 0 {
                                    ui.label(RichText::new("·").weak());
                                    return;
                                }
                                let color = match i {
                                    0 => status_color(200),
                                    1 => status_color(300),
                                    2 => status_color(400),
                                    _ => RED,
                                };
                                ui.label(RichText::new(n.to_string()).color(color));
                            });
                        }
                        row.col(|ui| {
                            ui.label(s.avg_ms().to_string());
                        });
                        row.col(|ui| {
                            ui.label(s.max_ms().to_string());
                        });
                        row.col(|ui| {
                            let text = if s.len_min == s.len_max {
                                display_format::human_size(s.len_max)
                            } else {
                                format!("{}–{}", display_format::human_size(s.len_min), display_format::human_size(s.len_max))
                            };
                            ui.label(text).on_hover_text("Response の Body の長さ（最小–最大）");
                        });
                        row.col(|ui| {
                            let params: Vec<&str> = s.params.iter().map(String::as_str).collect();
                            ui.add(egui::Label::new(RichText::new(params.join(" ")).monospace()).truncate());
                        });
                        if row.response().clicked() {
                            clicked = Some(k.clone());
                        }
                    });
                });
        });
        let e = &mut self.endpoints;
        if let Some(b) = sort_by {
            if e.sort == b {
                e.desc = !e.desc;
            } else {
                e.sort = b;
                e.desc = false;
            }
            e.rows = None;
        }
        if let Some(k) = clicked {
            e.selected = Some(k);
        }
    }

    /// 選んだエンドポイントの通信の一覧（新しい順）。
    pub(super) fn endpoint_flows(&mut self, ui: &mut egui::Ui) {
        let Some(key) = self.endpoints.selected.clone() else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("上の表で行を選ぶと、そのエンドポイントの通信を表示します").weak()));
            return;
        };
        let ids: Vec<i64> = self.endpoints.agg.groups.get(&key).map(|s| s.ids.iter().rev().copied().collect()).unwrap_or_default();
        ui.horizontal(|ui| {
            ui.strong(format!("{} {}{}", key.method, origin(&key), key.path));
            ui.label(RichText::new(format!("{} 件", ids.len())).weak());
        });
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        let mut clicked = None;
        let mut flow_action = None;
        let reader = self.reader.as_ref();
        let cache = &mut self.history.cache;
        let selected = self.selected_flow_id;
        ui.style_mut().interaction.selectable_labels = false;
        TableBuilder::new(ui)
            .id_salt("endpoint_flows")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(60.0))
            .column(Column::exact(112.0))
            .column(Column::exact(56.0))
            .column(Column::exact(64.0))
            .column(Column::exact(72.0))
            .column(Column::remainder().at_least(200.0).clip(true))
            .header(row_h, |mut h| {
                for t in ["#", "時刻", "Status", "ms", "Length", "Path"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, ids.len(), |mut row| {
                    let id = ids[row.index()];
                    if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(id)
                        && let Some(s) = reader.and_then(|r| r.summary(id).ok().flatten())
                    {
                        e.insert(s);
                    }
                    let Some(s) = cache.get(&id) else { return };
                    row.set_selected(selected == Some(id));
                    row.col(|ui| {
                        ui.label(RichText::new(id.to_string()).weak());
                    });
                    row.col(|ui| {
                        ui.label(display_format::format_time_short(s.started_at_us));
                    });
                    row.col(|ui| {
                        match s.status {
                            Some(code) => ui.label(RichText::new(code.to_string()).color(status_color(code))),
                            None => ui.label(RichText::new("ERR").color(RED)),
                        };
                    });
                    row.col(|ui| {
                        ui.label((s.duration_us / 1000).to_string());
                    });
                    row.col(|ui| {
                        ui.label(display_format::human_size(s.res_body_len));
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&s.target).truncate());
                    });
                    let resp = row.response();
                    if resp.clicked() {
                        clicked = Some(id);
                    }
                    resp.context_menu(|ui| {
                        if let Some(action) = flow_menu(ui, id, MenuContext::RelatedFlow) {
                            flow_action = Some(action);
                        }
                    });
                });
            });
        if let Some(id) = clicked {
            self.select_flow(id);
        }
        if let Some(action) = flow_action {
            action.apply(self);
        }
    }
}
