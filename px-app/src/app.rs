mod access_check_tab;
mod active_check_tab;
mod browser;
mod codec_window;
mod comparer_tab;
mod analysis;
mod check_targets;
mod structure;
mod copy_save;
mod detail;
mod editor_text;
mod endpoints_tab;
mod filter_bar;
mod findings_tab;
mod flow_menu;
mod history_actions;
mod history_search;
mod history_tab;
mod import_export;
mod intercept_tab;
mod intruder_tab;
mod mock_tab;
mod params_panel;
mod prefs;
mod project;
mod repeater_tab;
mod screen_map;
mod session_settings;
mod settings_tab;
mod site_map_tab;
mod split_pane;
#[cfg(test)]
mod smoke_tests;
#[cfg(test)]
mod readme_screenshots;
mod style;
mod window_bars;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use px_proxy::{CertAuthority, ProjectSettings, ProxyContext, ProxyServer};
use px_store::{Project, Reader};

use access_check_tab::AccessCheckState;
use active_check_tab::ActiveCheckState;
use codec_window::{CodecWindow, Selection};
use comparer_tab::ComparerState;
use detail::{Detail, DetailSearch, ViewMode};
use endpoints_tab::EndpointsState;
use findings_tab::FindingsState;
use history_tab::HistoryState;
use import_export::BackgroundTask;
use intercept_tab::InterceptState;
use intruder_tab::IntruderState;
use params_panel::ParamsPanel;
use prefs::UiPrefs;
use project::{NewProjectForm, load_recent_projects};
use repeater_tab::RepeaterState;
use site_map_tab::SiteMapState;

type DynError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Intercept,
    History,
    SiteMap,
    Repeater,
    Intruder,
    AccessCheck,
    ActiveCheck,
    Comparer,
    Analysis,
    Findings,
    Endpoints,
    Settings,
    Mock,
}

impl Tab {
    /// 通信の一覧（History と同じ表）を出すタブ
    fn has_list(self) -> bool {
        matches!(self, Self::History | Self::SiteMap)
    }

    /// 「ログ」の中の表示（同じ絞り込み条件の下で切り替える）
    fn is_log(self) -> bool {
        matches!(self, Self::History | Self::SiteMap | Self::Analysis)
    }

    /// 詳細ペインを出すタブ
    fn has_detail(self) -> bool {
        matches!(self, Self::History | Self::SiteMap | Self::Findings | Self::Endpoints)
    }
}

pub struct PxApp {
    runtime: tokio::runtime::Runtime,
    proxy_ctx: Arc<ProxyContext>,
    proxy: Option<ProxyServer>,
    listen_addr: String,
    browsers: browser::Launcher,

    project: Option<Project>,
    reader: Option<Reader>,
    /// writer がコミットしたら立つ。UI はこれを見て差分を取りに行く。
    store_changed: Arc<AtomicBool>,
    egui_ctx: egui::Context,
    recent_projects: Vec<PathBuf>,
    new_project_form: Option<NewProjectForm>,

    /// History / サイトマップの一覧
    history: HistoryState,
    /// 詳細を表示している行
    selected_flow_id: Option<i64>,
    detail: Option<Detail>,
    /// 詳細ペインの希望の表示方法 [Request, Response]
    preferred_view_modes: [ViewMode; 2],
    detail_search: DetailSearch,
    /// 詳細ペインで最後に選択したテキスト（デコード窓の入力に使う）
    text_selection: Option<Selection>,
    codec_window: CodecWindow,
    /// Repeater / Intercept のパラメータの表
    params_panel: ParamsPanel,
    /// 実行中のバックグラウンド処理（エクスポート / インポート）
    background_task: Option<BackgroundTask>,

    tab: Tab,
    /// 「ログ」で最後に開いていた表示（タブバーの「ログ」で戻る先）
    log_view: Tab,
    settings: ProjectSettings,
    settings_error: Option<String>,
    /// Intercept の停止中キューと編集中の内容
    intercept: InterceptState,
    repeater: RepeaterState,
    intruder: IntruderState,
    access_check: AccessCheckState,
    active_check: ActiveCheckState,
    site_map: SiteMapState,
    findings: FindingsState,
    endpoints: EndpointsState,
    analysis: analysis::State,
    comparer: ComparerState,
    /// テーマ・文字の大きさ
    ui_prefs: UiPrefs,

    status_message: String,
}

impl PxApp {
    fn shows_flow_detail(&self) -> bool {
        self.tab.has_detail() && self.detail.is_some()
            || self.tab == Tab::AccessCheck && self.access_check.has_selection()
            || self.tab == Tab::ActiveCheck && self.active_check.has_selection()
    }

    pub fn new(egui_ctx: egui::Context, opts: crate::launch_options::LaunchOptions) -> Result<Self, DynError> {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("px-net").build()?;
        let ca = Arc::new(CertAuthority::load_or_create(CertAuthority::default_dir())?);
        let ctx = ProxyContext::new(ca)?;
        let repaint = egui_ctx.clone();
        ctx.interceptor().set_change_listener(Some(Arc::new(move || repaint.request_repaint())));
        let prefs = UiPrefs::load();
        prefs.apply(&egui_ctx);
        let mut app = Self {
            runtime: rt,
            proxy_ctx: ctx,
            proxy: None,
            listen_addr: "127.0.0.1:8080".into(),
            browsers: Default::default(),
            project: None,
            reader: None,
            store_changed: Arc::new(AtomicBool::new(false)),
            egui_ctx,
            recent_projects: load_recent_projects(),
            new_project_form: None,
            history: HistoryState::default(),
            selected_flow_id: None,
            detail: None,
            preferred_view_modes: [ViewMode::Pretty; 2],
            detail_search: DetailSearch::default(),
            text_selection: None,
            codec_window: CodecWindow::default(),
            params_panel: ParamsPanel::default(),
            background_task: None,
            tab: Tab::History,
            log_view: Tab::History,
            settings: ProjectSettings::default(),
            settings_error: None,
            intercept: InterceptState::default(),
            repeater: RepeaterState::default(),
            intruder: IntruderState::default(),
            access_check: AccessCheckState::default(),
            active_check: ActiveCheckState::default(),
            site_map: SiteMapState::default(),
            findings: FindingsState::default(),
            endpoints: EndpointsState::default(),
            analysis: Default::default(),
            comparer: ComparerState::default(),
            ui_prefs: prefs,
            status_message: "案件を作成するか、既存の案件を開いてください".into(),
        };
        app.apply_launch(opts);
        Ok(app)
    }

    /// コマンドラインで指定された案件を開き、必要ならプロキシを開始する。
    fn apply_launch(&mut self, opts: crate::launch_options::LaunchOptions) {
        if let Some(listen) = opts.listen {
            self.listen_addr = listen;
        }
        let Some(dir) = opts.project else { return };
        if px_store::Project::is_project_dir(&dir) {
            self.open_project_dir(dir);
        } else {
            self.create_project(dir);
        }
        if opts.start && self.project.is_some() {
            self.start_proxy();
        }
    }

    // ---- プロキシ ---------------------------------------------------------

    fn start_proxy(&mut self) {
        if self.project.is_none() {
            self.status_message = "先に案件を作成するか開いてください".into();
            return;
        }
        let addr: SocketAddr = match self.listen_addr.trim().parse() {
            Ok(a) => a,
            Err(e) => {
                self.status_message = format!("待受アドレスが不正です: {e}");
                return;
            }
        };
        match self.runtime.block_on(ProxyServer::bind(addr, self.proxy_ctx.clone())) {
            Ok(p) => {
                self.status_message = format!("プロキシ待受開始: {}", p.local_addr());
                self.proxy = Some(p);
            }
            Err(e) => self.status_message = format!("待受に失敗しました ({addr}): {e}"),
        }
    }

    fn stop_proxy(&mut self) {
        if let Some(p) = self.proxy.take() {
            let _guard = self.runtime.enter();
            p.stop();
            self.status_message = "プロキシを停止しました".into();
        }
    }
}

impl eframe::App for PxApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.tab.is_log() {
            self.log_view = self.tab;
        }
        self.refresh_history();
        self.refresh_held();
        self.poll_task();
        self.poll_repeater();
        self.poll_intruder();
        self.poll_access_check();
        self.poll_active_check();
        self.handle_history_keys(&ctx);
        if self.tab == Tab::Findings {
            self.refresh_findings(&ctx);
        }
        if self.tab == Tab::Endpoints {
            self.refresh_endpoints(&ctx);
        }
        if self.shows_flow_detail()
            && self.new_project_form.is_none()
            && let Some(id) = self.selected_flow_id
            && ctx.input_mut(|i| i.consume_shortcut(&repeater_tab::SEND_TO_REPEATER_KEY))
        {
            self.send_to_repeater(id);
        }
        if self.shows_flow_detail()
            && self.detail.is_some()
            && self.new_project_form.is_none()
            && ctx.input_mut(|i| i.consume_shortcut(&detail::SEARCH_KEY))
        {
            self.detail_search.focus();
        }

        egui::Panel::top("top").show(ui, |ui| {
            self.menu_bar(ui);
            ui.add_space(2.0);
            if self.project.is_some() {
                self.toolbar(ui);
                ui.add_space(3.0);
                ui.separator();
                ui.add_space(3.0);
                self.tab_bar(ui);
                if self.tab.is_log() {
                    // 絞り込み条件を先に置き、その下で表示（一覧・サイトマップ・通信分析）を切り替える
                    ui.separator();
                    self.log_header(ui);
                }
            }
            ui.add_space(2.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        if self.project.is_some() {
            match self.tab {
                Tab::SiteMap => {
                    egui::Panel::left("site_map")
                        .resizable(true)
                        .default_size(320.0)
                        .min_size(160.0)
                        .show(ui, |ui| self.site_map_tree(ui));
                }
                Tab::Findings => {
                    egui::Panel::left("findings")
                        .resizable(true)
                        .default_size(380.0)
                        .min_size(200.0)
                        .show(ui, |ui| self.finding_groups_panel(ui));
                }
                _ => {}
            }
            if self.shows_flow_detail()
                || self.tab == Tab::Intruder && self.intruder.show_results() {
                egui::Panel::bottom("detail")
                    .resizable(true)
                    .default_size(360.0)
                    .min_size(120.0)
                    .show(ui, |ui| self.detail_pane(ui));
            }
            if self.tab == Tab::Endpoints && self.endpoints.has_selection() {
                egui::Panel::bottom("endpoint_flows")
                    .resizable(true)
                    .default_size(220.0)
                    .min_size(80.0)
                    .show(ui, |ui| self.endpoint_flows(ui));
            }
            match self.tab {
                Tab::History | Tab::SiteMap => {
                    egui::CentralPanel::default_margins().show(ui, |ui| {
                        self.list_header(ui);
                        ui.separator();
                        if self.history.rows().is_empty() {
                            ui.add_space(16.0);
                            ui.vertical_centered(|ui| {
                                if self.history.scanning {
                                    ui.spinner();
                                    ui.label("記録済みの通信を検索中です");
                                } else if self.history.total == 0 {
                                    ui.heading("通信はまだ記録されていません");
                                    ui.label("この案件で記録した通信や、HAR から読み込んだ通信がここに並びます。");
                                } else {
                                    ui.heading("条件に一致する通信がありません");
                                    ui.label("記録した通信は消えていません。");
                                }
                            });
                            return;
                        }
                        // 列の合計が画面より広いときは横にスクロールする（縦はテーブル自身がスクロールする）
                        egui::ScrollArea::horizontal()
                            .id_salt("history_h")
                            .auto_shrink(false)
                            .show(ui, |ui| self.history_table(ui));
                    });
                }
                Tab::Findings => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.finding_flows_table(ui));
                }
                Tab::Endpoints => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.endpoints_table(ui));
                }
                Tab::Analysis => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.analysis_tab(ui));
                }
                Tab::Comparer => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.comparer_tab(ui));
                }
                Tab::Intercept => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.intercept_tab(ui));
                }
                Tab::Repeater => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.repeater_tab(ui));
                }
                Tab::Intruder => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.intruder_tab(ui));
                }
                Tab::AccessCheck => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.access_check_tab(ui));
                }
                Tab::ActiveCheck => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.active_check_tab(ui));
                }
                Tab::Settings => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.settings_tab(ui));
                }
                Tab::Mock => {
                    egui::CentralPanel::default_margins().show(ui, |ui| self.mock_tab(ui));
                }
            }
        } else {
            egui::CentralPanel::default_margins().show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.welcome_screen(ui));
            });
        }
        self.new_project_window(&ctx);
        self.browser_window(&ctx);
        self.codec_window(&ctx);
        self.delete_confirm_window(&ctx);
        self.save_filter(false);
    }

    fn on_exit(&mut self) {
        // 書きかけの zip / 展開途中のフォルダを残さないよう中止して待つ
        if let Some(t) = self.background_task.take() {
            t.cancel_and_wait();
        }
        self.close_project();
    }
}
