//! 案件 zip・HAR のエクスポート / インポート。バックグラウンドスレッドで実行し、進捗を表示する。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;

use egui::RichText;
use px_store::{Project, StoreError};

use super::PxApp;

pub(super) enum TaskKind {
    ExportZip { dest: PathBuf },
    /// 展開が終わったら `dest` を開く
    ImportZip { dest: PathBuf },
    ExportHar { dest: PathBuf },
    /// 開いている案件に取り込む
    ImportHar { src: PathBuf },
}

impl TaskKind {
    fn label(&self) -> &'static str {
        match self {
            Self::ExportZip { .. } => "エクスポート",
            Self::ImportZip { .. } => "インポート",
            Self::ExportHar { .. } => "HAR のエクスポート",
            Self::ImportHar { .. } => "HAR のインポート",
        }
    }
}

/// バックグラウンド処理の本体。終わったら件数（数えない処理は 0）を返す。
type Work = Box<dyn FnOnce(px_store::Progress<'_>) -> px_store::Result<usize> + Send>;

#[derive(Default)]
struct Shared {
    done: AtomicU64,
    total: AtomicU64,
    cancel: AtomicBool,
}

pub(super) struct BackgroundTask {
    kind: TaskKind,
    shared: Arc<Shared>,
    handle: JoinHandle<px_store::Result<usize>>,
}

impl BackgroundTask {
    fn spawn(kind: TaskKind, egui_ctx: egui::Context, work: Work) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let s = shared.clone();
        let handle = std::thread::Builder::new().name("px-task".into()).spawn(move || {
            let mut last_pct = u64::MAX;
            let result = work(&mut |done, total| {
                s.done.store(done, Ordering::Relaxed);
                s.total.store(total, Ordering::Relaxed);
                // 再描画は 1% 進むごとに
                let pct = done.saturating_mul(100).checked_div(total).unwrap_or(0);
                if pct != last_pct {
                    last_pct = pct;
                    egui_ctx.request_repaint();
                }
                !s.cancel.load(Ordering::Relaxed)
            });
            egui_ctx.request_repaint();
            result
        })?;
        Ok(Self { kind, shared, handle })
    }

    fn percent(&self) -> u64 {
        let total = self.shared.total.load(Ordering::Relaxed);
        self.shared.done.load(Ordering::Relaxed).saturating_mul(100).checked_div(total).unwrap_or(0)
    }

    fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }

    /// 中止して終わるまで待つ（アプリ終了時）。
    pub(super) fn cancel_and_wait(self) {
        self.cancel();
        let _ = self.handle.join();
    }
}

impl PxApp {
    pub(super) fn task_running(&self) -> bool {
        self.background_task.is_some()
    }

    fn start_task(
        &mut self,
        kind: TaskKind,
        work: impl FnOnce(px_store::Progress<'_>) -> px_store::Result<usize> + Send + 'static,
    ) {
        let label = kind.label();
        match BackgroundTask::spawn(kind, self.egui_ctx.clone(), Box::new(work)) {
            Ok(t) => {
                self.status_message = format!("{label}中…");
                self.background_task = Some(t);
            }
            Err(e) => self.status_message = format!("{label}を開始できませんでした: {e}"),
        }
    }

    pub(super) fn menu_export_zip(&mut self) {
        if self.task_running() {
            return;
        }
        let Some(project) = &self.project else { return };
        let name = format!("{}.zip", project.manifest().name);
        let dir = project.dir().to_path_buf();
        if let Some(dest) =
            rfd::FileDialog::new().set_title("案件をエクスポート").set_file_name(name).add_filter("zip", &["zip"]).save_file()
        {
            let d = dest.clone();
            self.start_task(TaskKind::ExportZip { dest }, move |p| Project::export_dir(&dir, &d, p).map(|()| 0));
        }
    }

    pub(super) fn menu_import_zip(&mut self) {
        if self.task_running() {
            return;
        }
        let Some(zip) = rfd::FileDialog::new().set_title("案件 zip を選択").add_filter("zip", &["zip"]).pick_file() else {
            return;
        };
        let Some(parent) = rfd::FileDialog::new().set_title("展開先のフォルダを選択").pick_folder() else {
            return;
        };
        let stem = zip.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "imported".into());
        let dest = parent.join(format!("{stem}.pxproj"));
        if dest.exists() {
            self.status_message = format!("展開先が既に存在します: {}", dest.display());
            return;
        }
        let d = dest.clone();
        self.start_task(TaskKind::ImportZip { dest }, move |p| Project::extract_zip(&zip, &d, p).map(|()| 0));
    }

    /// `ids` の通信を HAR に書き出す。
    pub(super) fn menu_export_har(&mut self, ids: Vec<i64>) {
        self.save_har(ids, false);
    }

    pub(super) fn save_har(&mut self, ids: Vec<i64>, overview: bool) {
        if self.task_running() {
            return;
        }
        let Some(project) = &self.project else { return };
        if ids.is_empty() {
            self.status_message = "書き出す通信がありません".into();
            return;
        }
        let name = if overview { "overview.har".to_owned() } else { format!("{}.har", project.manifest().name) };
        let title = if overview { "概要 HAR に保存（ホスト・パスは仮名、本文・ヘッダーなし）" } else { "HAR にエクスポート" };
        let dir = project.dir().to_path_buf();
        if let Some(dest) =
            rfd::FileDialog::new().set_title(title).set_file_name(name).add_filter("HAR", &["har", "json"]).save_file()
        {
            let d = dest.clone();
            self.start_task(TaskKind::ExportHar { dest }, move |p| {
                if overview { Project::export_overview_har(&dir, &ids, &d, p) }
                else { Project::export_har(&dir, &ids, &d, p) }
            });
        }
    }

    /// 記録したすべての通信を HAR に書き出す。
    pub(super) fn menu_export_har_all(&mut self) {
        let Some(reader) = &self.reader else { return };
        match reader.scan_after(0, &px_store::Filter::default(), None) {
            Ok(scan) => self.menu_export_har(scan.ids),
            Err(e) => self.status_message = format!("読み込みエラー: {e}"),
        }
    }

    /// HAR の通信を開いている案件に取り込む。
    pub(super) fn menu_import_har(&mut self) {
        if self.task_running() {
            return;
        }
        let Some(project) = &self.project else { return };
        let Some(src) = rfd::FileDialog::new().set_title("HAR を選択").add_filter("HAR", &["har", "json"]).pick_file() else {
            return;
        };
        let (sink, s) = (project.sink(), src.clone());
        self.start_task(TaskKind::ImportHar { src }, move |p| Project::import_har(&s, &sink, p));
    }

    /// 終わったタスクの後始末。毎フレーム呼ぶ。
    pub(super) fn poll_task(&mut self) {
        if !self.background_task.as_ref().is_some_and(|t| t.handle.is_finished()) {
            return;
        }
        let BackgroundTask { kind, handle, .. } = self.background_task.take().expect("checked above");
        let label = kind.label();
        let result = handle.join().unwrap_or_else(|_| Err(StoreError::Invalid("内部エラーで終了しました".into())));
        match (kind, result) {
            (TaskKind::ExportZip { dest }, Ok(_)) => self.status_message = format!("エクスポートしました: {}", dest.display()),
            (TaskKind::ImportZip { dest }, Ok(_)) => self.open_project_dir(dest),
            (TaskKind::ExportHar { dest }, Ok(n)) => self.status_message = format!("HAR に {n} 件を書き出しました: {}", dest.display()),
            (TaskKind::ImportHar { src }, Ok(n)) => {
                self.status_message = format!("HAR から {n} 件を取り込みました（備考に「HAR」と表示します）: {}", src.display());
            }
            (_, Err(StoreError::Cancelled)) => self.status_message = format!("{label}を中止しました"),
            (_, Err(e)) => self.status_message = format!("{label}失敗: {e}"),
        }
    }

    /// ステータスバーの進捗表示。
    pub(super) fn task_status(&mut self, ui: &mut egui::Ui) {
        let Some(t) = &self.background_task else { return };
        ui.spinner();
        ui.label(RichText::new(format!("{}中… {}%", t.kind.label(), t.percent())).small());
        if ui.small_button("中止").clicked() {
            t.cancel();
        }
        ui.separator();
    }
}
