//! サイトマップ: 記録した通信をホスト → パスのツリーで表示する。
//! ノードを選ぶと、その配下の通信だけを一覧（History と同じ表）に出す。
//! 「画面」に切り替えると、HTML の画面ごとに、その画面から出た遷移を並べる（`screen_map`）。

use std::collections::{BTreeMap, HashMap, HashSet};

use egui::RichText;
use egui::collapsing_header::CollapsingState;
use px_store::{Reader, SiteFilter, SiteRow};

use super::{PxApp, Tab};
use super::screen_map::{ScreenKey, ScreenMap};

/// ツリーの 1 ノード（パスの 1 区切り）。`count` は配下の通信の数。
#[derive(Default)]
struct PathNode {
    count: u32,
    children: BTreeMap<String, PathNode>,
}

impl PathNode {
    fn add(&mut self, segments: &[&str]) {
        self.count += 1;
        if let Some((first, rest)) = segments.split_first() {
            self.children.entry((*first).to_string()).or_default().add(rest);
        }
    }
}

/// ホストのノードのキー。ホスト名の順に並べる。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct HostKey {
    host: String,
    scheme: String,
    port: u16,
}

impl HostKey {
    fn origin(&self) -> String {
        px_store::url::origin(&self.scheme, &self.host, self.port)
    }
}

/// ツリーの種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SiteView {
    /// ホスト → パス
    #[default]
    Path,
    /// HTML の画面の遷移
    Screen,
}

/// 記録した通信 1 件の場所。
struct RowLoc {
    id: i64,
    /// `SiteMapState::host_keys` の位置
    host: u32,
    /// 区切りを詰めたパス（"/a/b"。ルートは ""）
    path: Box<str>,
}

#[derive(Default)]
pub(super) struct SiteMapState {
    pub(super) needs_update: bool,
    /// 記録したすべての通信の場所（ID の昇順）。ツリーは、このうち絞り込み条件に一致したものから作る
    rows: Vec<RowLoc>,
    host_keys: Vec<HostKey>,
    host_index: HashMap<HostKey, u32>,
    last_id: i64,
    /// 絞り込み結果から作ったツリー
    hosts: BTreeMap<HostKey, PathNode>,
    /// ツリーに入れた絞り込み結果の ID（画面のツリーの表示にも使う）
    in_tree: HashSet<i64>,
    /// ツリーを作った検索の世代と、入れ終えた絞り込み結果の数
    built: (u64, usize),
    /// 選んだノード。None なら全体
    pub(super) selected: Option<SiteFilter>,
    pub(super) view: SiteView,
    /// 画面のツリー。「画面」を表示しているときだけ読み込む
    pub(super) screens: ScreenMap,
    /// 一覧をノードで絞った条件（変わったら絞り直す）
    narrowed_for: Option<NarrowKey>,
}

type NarrowKey = (u64, usize, SiteView, Option<SiteFilter>, Option<ScreenKey>);

fn normalized_path(target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or("");
    path.split('/').filter(|s| !s.is_empty()).fold(String::new(), |mut p, seg| {
        p.push('/');
        p.push_str(seg);
        p
    })
}

impl SiteMapState {
    /// ツリーを作り直す（次の `update` で全件を読み直す）。
    pub(super) fn reset(&mut self) {
        *self = Self { selected: self.selected.take(), view: self.view, needs_update: true, ..Self::default() };
        self.screens.reset();
    }

    /// 新しく記録された通信の場所を読む。
    pub(super) fn update(&mut self, reader: &Reader) -> px_store::Result<()> {
        self.needs_update = false;
        let end = reader.max_id()?;
        for SiteRow { id, scheme, host, port, target } in reader.site_rows_after(self.last_id, false)? {
            self.last_id = id;
            let key = HostKey { host, scheme, port };
            let host = match self.host_index.get(&key) {
                Some(&i) => i,
                None => {
                    let i = self.host_keys.len() as u32;
                    self.host_keys.push(key.clone());
                    self.host_index.insert(key, i);
                    i
                }
            };
            self.rows.push(RowLoc { id, host, path: normalized_path(&target).into() });
        }
        self.last_id = self.last_id.max(end);
        if self.view == SiteView::Screen {
            self.screens.update(reader, false)?;
        }
        Ok(())
    }

    fn row(&self, id: i64) -> Option<&RowLoc> {
        self.rows.binary_search_by_key(&id, |r| r.id).ok().map(|i| &self.rows[i])
    }

    /// 絞り込み結果（昇順）のうち、まだツリーに入れていないものを入れる。検索がやり直されたら作り直す。
    fn build(&mut self, ids: &[i64], generation: u64) {
        if self.built.0 != generation || ids.len() < self.built.1 {
            self.hosts.clear();
            self.in_tree.clear();
            self.built = (generation, 0);
        }
        let last_loaded = self.rows.last().map_or(0, |r| r.id);
        let mut done = self.built.1;
        for &id in &ids[done..] {
            if id > last_loaded {
                // 場所をまだ読んでいない。次に読んでから入れる
                self.needs_update = true;
                break;
            }
            done += 1;
            // TLS パススルーなど、場所を持たない通信はツリーに入れない
            let Ok(i) = self.rows.binary_search_by_key(&id, |r| r.id) else { continue };
            let row = &self.rows[i];
            let key = self.host_keys[row.host as usize].clone();
            let segments: Vec<&str> = row.path.split('/').filter(|s| !s.is_empty()).collect();
            self.hosts.entry(key).or_default().add(&segments);
            self.in_tree.insert(id);
        }
        self.built.1 = done;
    }

    /// 一覧に出す行を、ツリーで選んだ場所で絞る。何も選んでいなければ None（絞り込み結果をそのまま出す）。
    fn narrow(&self, ids: &[i64]) -> Option<Vec<i64>> {
        match self.view {
            SiteView::Path => {
                let sel = self.selected.as_ref()?;
                let key = HostKey { host: sel.host.clone(), scheme: sel.scheme.clone(), port: sel.port };
                let host = self.host_index.get(&key).copied();
                let prefix = format!("{}/", sel.path);
                Some(
                    ids.iter()
                        .copied()
                        .filter(|&id| {
                            self.row(id).is_some_and(|r| {
                                Some(r.host) == host && (sel.path.is_empty() || *r.path == *sel.path || r.path.starts_with(&prefix))
                            })
                        })
                        .collect(),
                )
            }
            SiteView::Screen => {
                let screen = self.screens.selected_ids()?;
                Some(ids.iter().copied().filter(|id| screen.binary_search(id).is_ok()).collect())
            }
        }
    }
}

impl PxApp {
    /// サイトマップを表示しているあいだ、ツリーを絞り込み結果に合わせ、一覧をツリーの選択で絞る。
    pub(super) fn sync_site_map(&mut self) {
        if self.tab != Tab::SiteMap {
            self.history.narrowed = None;
            self.site_map.narrowed_for = None;
            return;
        }
        if self.site_map.needs_update
            && let Some(reader) = &self.reader
            && let Err(e) = self.site_map.update(reader)
        {
            self.status_message = format!("サイトマップの読み込みエラー: {e}");
        }
        let h = &self.history;
        self.site_map.build(&h.ids, h.generation);
        let sm = &self.site_map;
        let key = (h.generation, h.ids.len(), sm.view, sm.selected.clone(), sm.screens.selected.clone());
        if sm.narrowed_for.as_ref() != Some(&key) {
            self.history.narrowed = sm.narrow(&h.ids);
            self.site_map.narrowed_for = Some(key);
        }
    }
}

/// ツリーで起きた操作。
enum Action {
    Select(Option<SiteFilter>),
    SelectScreen(Option<ScreenKey>),
    Scope { host: String, exclude: bool },
}

impl PxApp {
    pub(super) fn site_map_tree(&mut self, ui: &mut egui::Ui) {
        let mut action = None;
        let mut switched = false;
        ui.horizontal_wrapped(|ui| {
            ui.strong("サイトマップ");
            switched |= ui.selectable_value(&mut self.site_map.view, SiteView::Path, "パス").changed();
            switched |= ui
                .selectable_value(&mut self.site_map.view, SiteView::Screen, "画面")
                .on_hover_text("HTML の画面を並べ、それぞれの画面から出た遷移を表示します（遷移元は Referer で決めます）")
                .changed();
        });
        let mut fold = None;
        ui.horizontal_wrapped(|ui| {
            if ui.small_button("すべて開く").clicked() {
                fold = Some(true);
            }
            if ui.small_button("すべて閉じる").clicked() {
                fold = Some(false);
            }
        });
        if let Some(open) = fold {
            let ctx = ui.ctx().clone();
            match self.site_map.view {
                SiteView::Path => {
                    for (key, node) in &self.site_map.hosts {
                        let site = SiteFilter { scheme: key.scheme.clone(), host: key.host.clone(), port: key.port, path: String::new() };
                        set_open_all(&ctx, &site, node, open);
                    }
                }
                SiteView::Screen => self.site_map.screens.set_open_all(&ctx, open),
            }
        }
        ui.separator();
        let sm = &self.site_map;
        let scope = &self.settings.scope;
        let empty = self.history.ids.is_empty() && !self.history.scanning;
        egui::ScrollArea::both().id_salt("site_map").auto_shrink(false).show(ui, |ui| {
            if sm.view == SiteView::Screen {
                if ui.selectable_label(sm.screens.selected.is_none(), RichText::new("（すべての通信）").weak()).clicked() {
                    action = Some(Action::SelectScreen(None));
                }
                if sm.screens.is_empty() {
                    ui.label(RichText::new("まだ HTML の画面の記録がありません").weak());
                }
                let mut select = None;
                sm.screens.tree(ui, &mut select, &sm.in_tree);
                if let Some(key) = select {
                    action = Some(Action::SelectScreen(key));
                }
                return;
            }
            if ui.selectable_label(sm.selected.is_none(), RichText::new("（すべての通信）").weak()).clicked() {
                action = Some(Action::Select(None));
            }
            if sm.hosts.is_empty() {
                ui.label(RichText::new(if empty { "条件に一致する通信がありません" } else { "読み込み中…" }).weak());
            }
            for (key, node) in &sm.hosts {
                let site = SiteFilter { scheme: key.scheme.clone(), host: key.host.clone(), port: key.port, path: String::new() };
                let mut label = RichText::new(format!("{}  ({})", key.origin(), node.count)).strong();
                if !scope.contains(&key.host, "/") {
                    label = RichText::new(format!("{}  ({})", key.origin(), node.count)).weak();
                }
                let resp = path_node_ui(ui, &site, label, node, sm.selected.as_ref(), &mut action);
                resp.context_menu(|ui| {
                    ui.label(RichText::new(&key.host).strong());
                    if ui.button("このホストを診断対象に追加").clicked() {
                        action = Some(Action::Scope { host: key.host.clone(), exclude: false });
                    }
                    if ui.button("このホストを診断対象から除外").clicked() {
                        action = Some(Action::Scope { host: key.host.clone(), exclude: true });
                    }
                });
            }
        });
        if switched {
            // 画面のツリーは「画面」を表示したときに読み込む
            self.site_map.needs_update = true;
            self.egui_ctx.request_repaint();
        }
        match action {
            Some(Action::Select(site)) => {
                self.site_map.selected = site;
                self.history.follow = true;
            }
            Some(Action::SelectScreen(key)) => {
                self.site_map.screens.selected = key;
                self.history.follow = true;
            }
            Some(Action::Scope { host, exclude }) => self.add_scope_host(&host, exclude),
            None => {}
        }
    }
}

fn node_id(site: &SiteFilter) -> egui::Id {
    egui::Id::new(("site_map", &site.scheme, &site.host, site.port, &site.path))
}

/// `node` と、その配下の子を持つノードをすべて開く / 閉じる。
/// 閉じたノードの中身は描かれないので、描画を待たずに折りたたみの状態を直接書く。
fn set_open_all(ctx: &egui::Context, site: &SiteFilter, node: &PathNode, open: bool) {
    if node.children.is_empty() {
        return;
    }
    let mut state = CollapsingState::load_with_default_open(ctx, node_id(site), site.path.is_empty());
    state.set_open(open);
    state.store(ctx);
    for (name, child) in &node.children {
        set_open_all(ctx, &SiteFilter { path: format!("{}/{name}", site.path), ..site.clone() }, child, open);
    }
}

/// 1 ノードを表示する（子があれば折りたたみ）。見出しの Response を返す。
fn path_node_ui(
    ui: &mut egui::Ui,
    site: &SiteFilter,
    label: RichText,
    node: &PathNode,
    selected: Option<&SiteFilter>,
    action: &mut Option<Action>,
) -> egui::Response {
    let is_selected = selected == Some(site);
    if node.children.is_empty() {
        let resp = ui
            .horizontal(|ui| {
                // 折りたたみボタンの分だけ下げて、兄弟の見出しと揃える
                ui.add_space(ui.spacing().indent);
                ui.selectable_label(is_selected, label)
            })
            .inner;
        if resp.clicked() {
            *action = Some(Action::Select(Some(site.clone())));
        }
        return resp;
    }
    let id = node_id(site);
    // ホストは開いた状態で始める
    let (_, header, _) = CollapsingState::load_with_default_open(ui.ctx(), id, site.path.is_empty())
        .show_header(ui, |ui| ui.selectable_label(is_selected, label))
        .body(|ui| {
            for (name, child) in &node.children {
                let child_site = SiteFilter { path: format!("{}/{name}", site.path), ..site.clone() };
                let text = if child.children.is_empty() { name.clone() } else { format!("{name}/") };
                let label = RichText::new(format!("{text}  ({})", child.count));
                path_node_ui(ui, &child_site, label, child, selected, action);
            }
        });
    if header.inner.clicked() {
        *action = Some(Action::Select(Some(site.clone())));
    }
    header.inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_counts_paths() {
        let mut root = PathNode::default();
        for path in ["/a/b", "/a/c", "/a", "/d"] {
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            root.add(&segs);
        }
        assert_eq!(root.count, 4);
        assert_eq!(root.children["a"].count, 3);
        assert_eq!(root.children["a"].children.len(), 2);
        assert!(root.children["d"].children.is_empty());
    }
}
