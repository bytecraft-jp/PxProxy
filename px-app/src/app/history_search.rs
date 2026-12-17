//! ログとサイトマップで共有する検索。実行中の検索は常に1件に絞る。

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use px_store::{Filter, Reader, Scan};

use super::site_map_tab::SiteView;
use super::{PxApp, Tab};

const SEARCH_SLICE: Duration = Duration::from_millis(50);

struct SearchJob {
    rx: Receiver<(Reader, px_store::Result<Scan>)>,
    interrupt: Box<dyn Fn() + Send + Sync>,
    stale: bool,
}

#[derive(Default)]
pub(super) struct HistorySearch {
    reader: Option<Reader>,
    job: Option<SearchJob>,
    pending: bool,
    scope: Option<px_proxy::Scope>,
}

impl HistorySearch {
    pub(super) fn cancel(&mut self) {
        if let Some(job) = &mut self.job {
            job.stale = true;
            (job.interrupt)();
        }
    }
}

impl PxApp {
    pub(super) fn reset_history_search(&mut self) {
        self.history.ids.clear();
        self.history.cache.clear();
        self.history.last_id = 0;
        self.history.search.cancel();
        self.history.search.pending = true;
        self.history.scanning = true;
        // 見えなくなった行を選んだまま削除しないように、選択は外す
        self.history.picked.clear();
        self.history.anchor = None;
        self.egui_ctx.request_repaint();
    }

    /// 一覧に適用する条件。サイトマップではツリーで選んだノードで絞る。
    fn effective_filter(&self) -> Filter {
        let mut f = self.history.filter.clone();
        if self.tab == Tab::SiteMap {
            match self.site_map.view {
                SiteView::Path => f.site = self.site_map.selected.clone(),
                SiteView::Screen => f.ids = self.site_map.screens.selected_ids(),
            }
        }
        f
    }

    pub(super) fn refresh_history(&mut self) {
        let wanted = self.effective_filter();
        // 正規表現の誤りなどで使えない条件は適用しない（フィルタバーに理由を出す）
        if wanted != self.history.applied && self.history.filter_form.error(&wanted).is_none() {
            self.history.applied = wanted;
            self.reset_history_search();
        }
        self.apply_store_changes();
        if self.tab == Tab::SiteMap
            && self.site_map.needs_update
            && let Some(reader) = &self.reader
            && let Err(e) = self.site_map.update(reader)
        {
            self.status_message = format!("サイトマップの読み込みエラー: {e}");
        }
        self.poll_history_search();
    }

    fn apply_store_changes(&mut self) {
        let Some(project) = &self.project else { return };
        if !self.store_changed.swap(false, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let changes = project.take_changes();
        let Some(reader) = &self.reader else { return };
        let initial = self.history.total == 0;
        if changes.flows() || initial {
            self.history.total = reader.count().unwrap_or(self.history.total);
            self.history.search.pending = true;
            self.finish_deletes();
            self.endpoints.dirty = true;
        }
        if changes.reset() {
            if changes.flows() { self.analysis = Default::default(); }
            self.endpoints.reset();
            self.findings.reload();
        }
        let stale_results = changes.reset() && changes.flows() && self.history.search.job.is_some();
        let filter = &self.history.applied;
        let annotation_filter = filter.noted_only || filter.colors != px_store::ALL_COLORS;
        if stale_results || (changes.annotations() && annotation_filter) {
            self.reset_history_search();
        }
        self.site_map.needs_update |= changes.flows() || initial;
        self.endpoints.dirty |= changes.findings();
        self.findings.dirty |= changes.findings() || initial;
        if changes.websocket()
            && let (Some(detail), Some(reader)) = (&mut self.detail, &self.reader)
        {
            detail.refresh_ws(reader);
        }
    }

    fn poll_history_search(&mut self) {
        let Some(project) = &self.project else { return };
        let history = &mut self.history;
        let search = &mut history.search;
        if let Some(job) = search.job.take() {
            match job.rx.try_recv() {
                Ok((reader, result)) => {
                    search.reader = Some(reader);
                    if !job.stale {
                        match result {
                            Ok(scan) => {
                                history.last_id = scan.upto;
                                history.ids.extend(scan.ids);
                                search.pending |= !scan.complete;
                            }
                            Err(e) => self.status_message = format!("読み込みエラー: {e}"),
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    search.job = Some(job);
                    return;
                }
                Err(TryRecvError::Disconnected) => self.status_message = "履歴検索が中断されました".into(),
            }
        }
        history.scanning = search.pending;
        if !std::mem::take(&mut search.pending) {
            return;
        }
        let reader = match search.reader.take().map_or_else(|| project.reader(), Ok) {
            Ok(r) => r,
            Err(e) => {
                self.status_message = e.to_string();
                history.scanning = false;
                return;
            }
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let interrupt = Box::new(reader.interrupt());
        search.job = Some(SearchJob { rx, interrupt, stale: false });
        let (after, filter) = (history.last_id, history.applied.clone());
        // スコープの再登録は SQLite のステートメントキャッシュを破棄するため変更時だけ行う。
        let scope = if search.scope.as_ref() != Some(&self.settings.scope) {
            search.scope = Some(self.settings.scope.clone());
            search.scope.clone()
        } else {
            None
        };
        let ctx = self.egui_ctx.clone();
        self.runtime.spawn_blocking(move || {
            let result = (|| {
                if let Some(scope) = scope {
                    reader.set_scope(move |host, path| scope.contains(host, path))?;
                }
                reader.scan_after(after, &filter, Some(Instant::now() + SEARCH_SLICE))
            })();
            let _ = tx.send((reader, result));
            ctx.request_repaint();
        });
    }
}
