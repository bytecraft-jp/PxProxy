//! 検出タブ: パッシブチェックの結果を、チェックの種類とホストでまとめて表示する。

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use egui::{Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use px_store::versions::{self, VersionRow};
use px_store::{Finding, FindingGroup, Severity, passive};

use super::flow_menu::{MenuContext, flow_menu};
use super::style::{severity_color, status_color};
use super::PxApp;

struct FindingsDelta {
    upto: i64,
    groups: Vec<FindingGroup>,
    items: Vec<Finding>,
    progress: (i64, i64),
}

/// 記録が続いている間に一覧を読み直す間隔
const RELOAD_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct FindingsState {
    upto: i64,
    items_upto: i64,
    loading: Option<Receiver<px_store::Result<FindingsDelta>>>,
    groups: Vec<FindingGroup>,
    /// 記録が増えた（読み直しが要る）
    pub(super) dirty: bool,
    loaded_at: Option<Instant>,
    in_scope_only: bool,
    /// 選んだ (チェック, ホスト)
    selected: Option<(String, String)>,
    items: Vec<Finding>,
    /// この detail の検出だけを表示する
    detail_filter: Option<String>,
    /// パッシブチェックの進み具合 (調べ終えた数, 全体)
    progress: (i64, i64),
    /// 開いているバージョン一覧の窓
    versions: Option<Vec<VersionRow>>,
    /// バージョン一覧の絞り込み（ホスト・製品）
    versions_search: String,
    /// 左の一覧のまとめ方
    group_by: GroupBy,
    /// 左の一覧の絞り込み（ホスト・検出名）
    search: String,
}

/// 左の一覧のまとめ方。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum GroupBy {
    /// 検出の種類 → ホスト
    #[default]
    Check,
    /// ホスト → 検出の種類
    Host,
}

impl FindingsState {
    #[cfg(test)]
    pub(super) fn loaded(&self) -> bool {
        self.loading.is_none() && !self.dirty
    }

    pub(super) fn clear(&mut self) {
        *self = Self { dirty: true, ..Self::default() };
    }

    fn merge(&mut self, delta: FindingsDelta) {
        if self.upto == 0 {
            self.groups = delta.groups;
        } else if !delta.groups.is_empty() {
            let mut groups: HashMap<_, _> = self.groups.drain(..).map(|g| ((g.check.clone(), g.host.clone()), g)).collect();
            for g in delta.groups {
                groups
                    .entry((g.check.clone(), g.host.clone()))
                    .and_modify(|old| {
                        old.flows += g.flows;
                        old.severity = old.severity.max(g.severity);
                    })
                    .or_insert(g);
            }
            self.groups = groups.into_values().collect();
            self.groups.sort_unstable_by(|a, b| {
                b.severity.cmp(&a.severity).then_with(|| a.check.cmp(&b.check)).then_with(|| a.host.cmp(&b.host))
            });
        }
        self.upto = delta.upto;
        self.items_upto = delta.upto;
        self.items.extend(delta.items);
        self.progress = delta.progress;
    }

    pub(super) fn reload(&mut self) {
        self.loading = None;
        self.upto = 0;
        self.items_upto = 0;
        self.items.clear();
        self.groups.clear();
        self.dirty = true;
        self.loaded_at = None;
    }
}

impl PxApp {
    /// 表示中なら、記録が増えた分を（間隔を空けて）読み直す。
    pub(super) fn refresh_findings(&mut self, ctx: &egui::Context) {
        let f = &mut self.findings;
        if let Some(rx) = &f.loading {
            match rx.try_recv() {
                Ok(Ok(delta)) => f.merge(delta),
                Ok(Err(e)) => self.status_message = format!("検出の読み込みに失敗: {e}"),
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => self.status_message = "検出の集計が中断されました".into(),
            }
            f.loading = None;
        }
        if !f.dirty {
            return;
        }
        if let Some(at) = f.loaded_at
            && at.elapsed() < RELOAD_INTERVAL
        {
            ctx.request_repaint_after(RELOAD_INTERVAL.saturating_sub(at.elapsed()));
            return;
        }
        let Some(project) = &self.project else { return };
        let reader = project.reader();
        let scope = self.settings.scope.clone();
        let (after, items_after, scoped) = (f.upto, f.items_upto, f.in_scope_only);
        let selected = f.selected.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        f.loading = Some(rx);
        f.dirty = false;
        f.loaded_at = Some(Instant::now());
        let ctx = ctx.clone();
        self.runtime.spawn_blocking(move || {
            let result = (|| -> px_store::Result<FindingsDelta> {
                let reader = reader?;
                if scoped {
                    reader.set_scope(move |host, path| scope.contains(host, path))?;
                }
                let upto = reader.passive_upto()?;
                let groups = reader.finding_groups_between(scoped, after, upto)?;
                let items = match selected {
                    Some((check, host)) => reader.findings_between(&check, &host, scoped, items_after, upto)?,
                    None => Vec::new(),
                };
                Ok(FindingsDelta { upto, groups, items, progress: reader.passive_progress()? })
            })();
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    pub(super) fn finding_groups_panel(&mut self, ui: &mut egui::Ui) {
        let f = &mut self.findings;
        let mut select = None;
        let mut rescan = false;
        let mut open_versions = false;
        ui.horizontal_wrapped(|ui| {
            ui.strong("記録済みの通信を確認");
            if ui
                .toggle_value(&mut f.in_scope_only, "診断対象のみ")
                .on_hover_text("「診断対象 / ルール」タブで設定したホスト・パスの検出だけを表示")
                .changed()
            {
                f.reload();
            }
            if ui.button("全ログを再確認").on_hover_text("保存済みの通信をすべて調べ直します。サーバーへの再送信はありません").clicked() {
                rescan = true;
            }
        });
        ui.label(RichText::new("記録した通信のヘッダや本文を調べるだけで、通信は送りません。").small().weak());
        if ui
            .button(RichText::new("製品とバージョンの一覧を開く").strong())
            .on_hover_text("ホストごとの製品とバージョンを表にします（報告書用の CSV・脆弱性の検索リンク）")
            .clicked()
        {
            open_versions = true;
        }
        let (done, total) = f.progress;
        if done < total {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(format!("調べています… {done} / {total} 件")).small());
            });
        }
        ui.separator();
        let mut fold = None;
        ui.horizontal_wrapped(|ui| {
            ui.label("まとめ方");
            ui.selectable_value(&mut f.group_by, GroupBy::Check, "種類ごと").on_hover_text("検出の種類の下にホストを並べます");
            ui.selectable_value(&mut f.group_by, GroupBy::Host, "ホストごと").on_hover_text("ホストの下に検出の種類を並べます");
            ui.separator();
            if ui.small_button("すべて開く").clicked() {
                fold = Some(true);
            }
            if ui.small_button("すべて閉じる").clicked() {
                fold = Some(false);
            }
        });
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut f.search).hint_text("🔍 ホスト・検出名で絞り込み").desired_width(ui.available_width() - 40.0));
            if !f.search.is_empty() && ui.small_button("✕").on_hover_text("絞り込みを解除").clicked() {
                f.search.clear();
            }
        });
        let needle = f.search.trim().to_lowercase();
        let title_of = |check: &str| passive::check(check).map_or(check.to_string(), |c| c.title.to_string());
        let hit = |g: &FindingGroup| needle.is_empty() || g.host.to_lowercase().contains(&needle) || title_of(&g.check).to_lowercase().contains(&needle);
        // 絞り込み中は、一致したものが見えるように開いておく
        let force = if needle.is_empty() { fold } else { Some(true) };
        egui::ScrollArea::vertical().id_salt("finding_groups").auto_shrink(false).show(ui, |ui| {
            if f.groups.is_empty() {
                ui.label(RichText::new("検出はまだありません").weak());
            }
            let groups: Vec<&FindingGroup> = f.groups.iter().filter(|g| hit(g)).collect();
            if !f.groups.is_empty() && groups.is_empty() {
                ui.label(RichText::new("絞り込みに一致する検出はありません").weak());
            }
            let is_sel = |g: &FindingGroup| f.selected.as_ref().is_some_and(|(c, h)| *c == g.check && *h == g.host);
            match f.group_by {
                GroupBy::Check => {
                    // groups は重要度 → 種類 → ホストの順。種類ごとに、最初に出た順でまとめる
                    let mut checks: Vec<(&str, Vec<&FindingGroup>)> = Vec::new();
                    for g in &groups {
                        match checks.iter_mut().find(|(c, _)| *c == g.check) {
                            Some((_, members)) => members.push(g),
                            None => checks.push((&g.check, vec![g])),
                        }
                    }
                    let mut last: Option<Severity> = None;
                    for (check, members) in &checks {
                        let severity = members.iter().map(|g| g.severity).max().unwrap_or(Severity::Info);
                        if last != Some(severity) {
                            last = Some(severity);
                            ui.add_space(4.0);
                            ui.label(RichText::new(format!("重要度: {}", severity.label())).color(severity_color(ui, severity)).strong());
                        }
                        let flows: i64 = members.iter().map(|g| g.flows).sum();
                        let header = RichText::new(format!("{}   {} ホスト / {flows} 件", title_of(check), members.len()));
                        egui::CollapsingHeader::new(header)
                            .id_salt(("finding_check", check))
                            .default_open(false)
                            .open(force)
                            .show(ui, |ui| {
                                for g in members {
                                    if ui.selectable_label(is_sel(g), format!("{}  ({} 件)", g.host, g.flows)).clicked() {
                                        select = Some((g.check.clone(), g.host.clone()));
                                    }
                                }
                            });
                    }
                }
                GroupBy::Host => {
                    let mut hosts: std::collections::BTreeMap<&str, Vec<&FindingGroup>> = std::collections::BTreeMap::new();
                    for g in &groups {
                        hosts.entry(g.host.as_str()).or_default().push(g);
                    }
                    for (host, members) in hosts {
                        let severity = members.iter().map(|g| g.severity).max().unwrap_or(Severity::Info);
                        let header = RichText::new(format!("{host}   {} 種類（最高: {}）", members.len(), severity.label()));
                        egui::CollapsingHeader::new(header)
                            .id_salt(("finding_host", host))
                            .default_open(false)
                            .open(force)
                            .show(ui, |ui| {
                                for g in members {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("[{}]", g.severity.label())).color(severity_color(ui, g.severity)));
                                        if ui.selectable_label(is_sel(g), format!("{}  ({} 件)", title_of(&g.check), g.flows)).clicked() {
                                            select = Some((g.check.clone(), g.host.clone()));
                                        }
                                    });
                                }
                            });
                    }
                }
            }
        });
        if let Some(sel) = select {
            f.loading = None;
            f.items_upto = 0;
            f.selected = Some(sel);
            f.items.clear();
            f.detail_filter = None;
            f.dirty = true;
            f.loaded_at = None;
        }
        if open_versions {
            self.load_versions();
        }
        self.versions_window(ui.ctx());
        if rescan && let Some(p) = &self.project {
            p.sink().rescan_passive();
            self.status_message = "パッシブチェックをやり直しています".into();
            self.findings.dirty = true;
            self.findings.loaded_at = None;
        }
    }

    pub(super) fn finding_flows_table(&mut self, ui: &mut egui::Ui) {
        let Some((check_id, host)) = self.findings.selected.clone() else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("左の一覧から検出を選ぶと、該当する通信を表示します").weak()));
            return;
        };
        let check = passive::check(&check_id);
        ui.horizontal(|ui| {
            if let Some(c) = check {
                ui.label(RichText::new(format!("[{}]", c.severity.label())).color(severity_color(ui, c.severity)).strong());
                ui.heading(c.title);
            } else {
                ui.heading(&check_id);
            }
            ui.label(RichText::new(&host).weak());
        });
        if let Some(c) = check {
            ui.label(c.description);
        }
        if check_id == "tech" {
            ui.add_space(4.0);
            self.tech_reasons(ui);
        }
        if let Some(detail) = &self.findings.detail_filter {
            let mut clear = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("絞り込み: {detail}")).strong());
                clear = ui.small_button("解除").clicked();
            });
            if clear {
                self.findings.detail_filter = None;
            }
        }
        ui.add_space(4.0);

        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
        let mut clicked = None;
        let mut flow_action = None;
        let items = &self.findings.items;
        let filter = self.findings.detail_filter.as_ref();
        let shown: Vec<&Finding> = items.iter().filter(|f| filter.is_none_or(|d| f.detail == *d)).collect();
        let reader = self.reader.as_ref();
        let cache = &mut self.history.cache;
        let selected = self.selected_flow_id;
        ui.style_mut().interaction.selectable_labels = false;
        TableBuilder::new(ui)
            .id_salt("finding_items")
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(60.0))
            .column(Column::exact(64.0))
            .column(Column::initial(360.0).clip(true))
            .column(Column::exact(56.0))
            .column(Column::remainder().at_least(160.0).clip(true))
            .header(row_h, |mut h| {
                for t in ["#", "Method", "Path", "Status", "見つかったもの"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, shown.len(), |mut row| {
                    let f = shown[row.index()];
                    if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(f.flow_id)
                        && let Some(s) = reader.and_then(|r| r.summary(f.flow_id).ok().flatten())
                    {
                        e.insert(s);
                    }
                    let s = cache.get(&f.flow_id);
                    row.set_selected(selected == Some(f.flow_id));
                    row.col(|ui| {
                        ui.label(RichText::new(f.flow_id.to_string()).weak());
                    });
                    row.col(|ui| {
                        ui.label(s.map_or("", |s| s.method.as_str()));
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(s.map_or("", |s| s.target.as_str())).truncate());
                    });
                    row.col(|ui| {
                        if let Some(code) = s.and_then(|s| s.status) {
                            ui.label(RichText::new(code.to_string()).color(status_color(code)));
                        }
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&f.detail).monospace()).truncate()).on_hover_text(&f.detail);
                    });
                    let resp = row.response();
                    if resp.clicked() {
                        clicked = Some(f.flow_id);
                    }
                    resp.context_menu(|ui| {
                        if let Some(action) = flow_menu(ui, f.flow_id, MenuContext::RelatedFlow) {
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

    /// 「使われている技術」の検出を全ホストから読み、製品とバージョンの一覧にする。
    fn load_versions(&mut self) {
        let Some(reader) = &self.reader else { return };
        let scoped = self.findings.in_scope_only;
        let result = (|| -> px_store::Result<Vec<VersionRow>> {
            let upto = reader.passive_upto()?;
            let mut items: Vec<(String, Finding)> = Vec::new();
            for g in reader.finding_groups_between(scoped, 0, upto)?.into_iter().filter(|g| g.check == "tech") {
                items.extend(reader.findings_between("tech", &g.host, scoped, 0, upto)?.into_iter().map(|f| (g.host.clone(), f)));
            }
            Ok(versions::version_report(items.iter().map(|(h, f)| (h.as_str(), f.detail.as_str(), f.flow_id))))
        })();
        match result {
            Ok(rows) => {
                self.status_message = format!("バージョン一覧: {} 行", rows.len());
                self.findings.versions = Some(rows);
            }
            Err(e) => self.status_message = format!("検出の読み込みに失敗: {e}"),
        }
    }

    fn versions_window(&mut self, ctx: &egui::Context) {
        let Some(all) = &self.findings.versions else { return };
        let search = &mut self.findings.versions_search;
        let mut open = true;
        let mut save = false;
        let needle = search.trim().to_lowercase();
        let rows: Vec<VersionRow> = all
            .iter()
            .filter(|r| needle.is_empty() || r.host.to_lowercase().contains(&needle) || r.product.to_lowercase().contains(&needle))
            .cloned()
            .collect();
        let rows = &rows;
        egui::Window::new("製品とバージョン").open(&mut open).default_size([860.0, 420.0]).show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(search).hint_text("🔍 ホスト・製品で絞り込み").desired_width(220.0));
                ui.label(if needle.is_empty() { format!("{} 行", rows.len()) } else { format!("{} 行 / 全 {} 行", rows.len(), all.len()) });
                ui.separator();
                if ui.button("CSV をコピー").on_hover_text("表示中の行をコピーします").clicked() {
                    ui.ctx().copy_text(versions::to_csv(rows));
                }
                save = ui.button("CSV で保存…").on_hover_text("表示中の行を保存します").clicked();
            });
            ui.label(
                RichText::new("記録した応答のヘッダ・本文から推測したものです（通信は送りません）。バージョンを隠していても、ほかの手掛かりで判定できることがあります。検索リンクで公開されている脆弱性を確認してください。")
                    .small()
                    .weak(),
            );
            ui.separator();
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            TableBuilder::new(ui)
                .id_salt("version_rows")
                .striped(true)
                .resizable(true)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::initial(180.0).clip(true))
                .column(Column::initial(160.0).clip(true))
                .column(Column::initial(90.0).clip(true))
                .column(Column::initial(300.0).clip(true))
                .column(Column::exact(56.0))
                .column(Column::remainder().at_least(60.0))
                .header(row_h, |mut h| {
                    for t in ["ホスト", "製品", "バージョン", "根拠", "通信数", "調べる"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, rows.len(), |mut row| {
                        let r = &rows[row.index()];
                        row.col(|ui| {
                            ui.add(egui::Label::new(&r.host).truncate());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(&r.product).strong()).truncate());
                        });
                        row.col(|ui| {
                            if r.version.is_empty() {
                                ui.label(RichText::new("不明").weak());
                            } else {
                                ui.label(RichText::new(&r.version).monospace());
                            }
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(&r.evidence).monospace()).truncate()).on_hover_text(&r.evidence);
                        });
                        row.col(|ui| {
                            ui.label(r.flows.to_string());
                        });
                        row.col(|ui| {
                            for (name, url) in versions::search_links(&r.product, &r.version) {
                                ui.hyperlink_to(name, url);
                            }
                        });
                    });
                });
        });
        if save && let Some(path) = rfd::FileDialog::new().set_title("バージョン一覧を保存").set_file_name("versions.csv").add_filter("CSV", &["csv"]).save_file() {
            // Excel で文字化けしないよう BOM を付ける
            let mut bytes = "\u{feff}".as_bytes().to_vec();
            bytes.extend_from_slice(versions::to_csv(rows).as_bytes());
            self.status_message = match std::fs::write(&path, bytes) {
                Ok(()) => format!("保存しました: {}", path.display()),
                Err(e) => format!("保存に失敗: {e}"),
            };
        }
        if !open {
            self.findings.versions = None;
        }
    }

    /// 「使われている技術」: 技術ごとに、判定した理由と通信の数を並べる。理由を選ぶとその通信に絞り込む。
    fn tech_reasons(&mut self, ui: &mut egui::Ui) {
        /// (技術名, 通信の数, [(理由, detail, 通信の数)])
        type Tech<'a> = (&'a str, usize, Vec<(&'a str, &'a str, usize)>);
        let f = &self.findings;
        let mut techs: Vec<Tech<'_>> = Vec::new();
        let mut flows: HashSet<(&str, i64)> = HashSet::new();
        // detail は「技術名（理由）」
        for item in &f.items {
            let (name, reason) = item
                .detail
                .split_once('（')
                .map_or((item.detail.as_str(), ""), |(n, r)| (n, r.strip_suffix('）').unwrap_or(r)));
            let i = techs.iter().position(|t| t.0 == name).unwrap_or_else(|| {
                techs.push((name, 0, Vec::new()));
                techs.len() - 1
            });
            let t = &mut techs[i];
            // 1 つの通信に同じ技術の理由が複数あっても、技術の数は 1 回
            if flows.insert((name, item.flow_id)) {
                t.1 += 1;
            }
            match t.2.iter_mut().find(|r| r.1 == item.detail) {
                Some(r) => r.2 += 1,
                None => t.2.push((reason, &item.detail, 1)),
            }
        }
        techs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        for t in &mut techs {
            t.2.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(b.0)));
        }

        let mut toggle = None;
        egui::ScrollArea::vertical()
            .id_salt("tech_reasons")
            .max_height(ui.available_height() * 0.4)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("tech_reasons_grid").num_columns(3).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                    ui.strong("技術");
                    ui.strong("判定理由");
                    ui.strong("件数");
                    ui.end_row();
                    for (name, n, reasons) in &techs {
                        for (i, (reason, detail, count)) in reasons.iter().enumerate() {
                            if i == 0 {
                                ui.label(RichText::new(*name).strong()).on_hover_text(format!("{n} 件の通信"));
                            } else {
                                ui.label("");
                            }
                            let on = f.detail_filter.as_deref() == Some(*detail);
                            if ui.selectable_label(on, RichText::new(*reason).monospace()).on_hover_text("この理由の通信だけを表示").clicked() {
                                toggle = Some((!on).then(|| detail.to_string()));
                            }
                            ui.label(count.to_string());
                            ui.end_row();
                        }
                    }
                });
            });
        if let Some(filter) = toggle {
            self.findings.detail_filter = filter;
        }
    }
}
