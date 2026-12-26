//! 案件に含めない端末側のブラウザ設定。プロファイル名はファイル名に使わない。
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::PxApp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Browser {
    Chrome,
    Edge,
}

const BROWSERS: [Browser; 2] = [Browser::Chrome, Browser::Edge];

impl Browser {
    fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
        }
    }

    fn detect(self) -> Option<PathBuf> {
        #[cfg(windows)]
        {
            let suffix = match self {
                Self::Chrome => "Google/Chrome/Application/chrome.exe",
                Self::Edge => "Microsoft/Edge/Application/msedge.exe",
            };
            ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "LOCALAPPDATA"]
                .into_iter()
                .filter_map(std::env::var_os)
                .map(|base| PathBuf::from(base).join(suffix))
                .find(|p| p.is_file())
        }
        #[cfg(not(windows))]
        {
            let options = match self {
                Self::Chrome => [
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/usr/bin/google-chrome",
                    "/usr/bin/google-chrome-stable",
                ],
                Self::Edge => [
                    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                    "/usr/bin/microsoft-edge",
                    "/usr/bin/microsoft-edge-stable",
                ],
            };
            options.into_iter().map(PathBuf::from).find(|p| p.is_file())
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Profile {
    browser: Browser,
    name: String,
}

impl Profile {
    fn key(&self) -> String {
        let hash = blake3::hash(self.name.as_bytes());
        format!("{}-{}", self.browser.name(), &hash.to_hex()[..24])
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    paths: [String; 2],
    url: String,
    profiles: Vec<Profile>,
}

impl Settings {
    fn executable(&self, browser: Browser) -> Result<PathBuf, String> {
        let path = self.paths[browser as usize].trim();
        let exe = if path.is_empty() {
            browser.detect().ok_or_else(|| {
                format!(
                    "{} が見つかりません。ブラウザ設定で実行ファイルを選択してください",
                    browser.name()
                )
            })?
        } else {
            PathBuf::from(path)
        };
        if !exe.is_absolute() || !exe.is_file() {
            return Err(format!("実行ファイルの絶対パスを確認してください: {}", exe.display()));
        }
        #[cfg(windows)]
        if !exe.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
            return Err("ブラウザの .exe を指定してください".into());
        }
        Ok(exe)
    }

    fn load(dir: &Path) -> Result<Self, String> {
        match fs::read(dir.join("settings.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("ブラウザ設定を読み込めません: {e}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn save(&self, dir: &Path) -> Result<(), String> {
        start_url(&self.url)?;
        for browser in BROWSERS {
            if !self.paths[browser as usize].trim().is_empty() {
                self.executable(browser)?;
            }
        }
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
        serde_json::to_writer_pretty(tmp.as_file(), self).map_err(|e| e.to_string())?;
        tmp.persist(dir.join("settings.json")).map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn start_url(value: &str) -> Result<&str, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok("about:blank");
    }
    let valid = value.split_once("://").is_some_and(|(scheme, rest)| {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
            && !host.is_empty()
            && !host.contains('@')
            && !host.starts_with(':')
    });
    if !valid
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\'))
    {
        return Err(
            "開始 URL は http:// または https:// で始まる URL を指定してください（認証情報・空白は不可）".into(),
        );
    }
    Ok(value)
}

fn proxy_addr(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }
    addr
}

const MARKER: &str = "pxproxy.html";

fn marker_page(project: &str, profile: &Profile, addr: SocketAddr) -> String {
    fn escape(text: &str) -> String {
        text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }
    let project = escape(project);
    let name = escape(&profile.name);
    let browser = profile.browser.name();
    let addr = proxy_addr(addr);
    let port = addr.port();
    format!(
        r#"<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>🟧 PX PROXY · {port} · {name}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23ff7800'/%3E%3Cpath d='M9 26V6h9a7 7 0 010 14h-4v6zm5-11h4a2 2 0 000-4h-4z' fill='%2316202a'/%3E%3C/svg%3E">
<style>
*{{box-sizing:border-box}}body{{background:#14212e;color:#f4f7fa;margin:0;font:16px/1.7 system-ui,sans-serif;border-top:9px solid #ff861f}}
main{{max-width:680px;margin:9vh auto;padding:24px;overflow-wrap:anywhere}}b{{background:#ff861f;color:#14212e;padding:6px 12px;border-radius:6px;letter-spacing:.1em}}
h1{{font-size:clamp(24px,5vw,34px);line-height:1.4}}dl{{padding:12px 24px;border-radius:12px;background:#223446}}
div{{display:grid;grid-template-columns:7em 1fr;padding:12px 0}}div+div{{border-top:1px solid #415163}}dt,p{{color:#c6d4e1}}dd{{margin:0;font-weight:600}}code{{color:#ffaf69;font-size:18px}}
</style></head><body><main><b>PX PROXY</b><h1>プロキシ設定付きブラウザ</h1>
<dl><div><dt>案件</dt><dd>{project}</dd></div><div><dt>プロファイル</dt><dd>{browser} ／ {name}</dd></div>
<div><dt>プロキシ</dt><dd><code>{addr}</code></dd></div></dl>
<p>このタブを目印に残し、別のタブで作業してください。タブを閉じてもプロキシ設定は解除されません。</p>
<p>表示は起動時の設定です。通信の記録状況は pxproxy の「ログ」で確認してください。案件を切り替える前に、このブラウザを閉じてください。</p>
</main></body></html>"#
    )
}

fn command(exe: &Path, browser: Browser, addr: SocketAddr, dir: &Path, temporary: bool, url: &str) -> Command {
    let mut cmd = Command::new(exe);
    let mut user_dir = std::ffi::OsString::from("--user-data-dir=");
    user_dir.push(dir);
    cmd.arg(user_dir)
        .arg(format!("--proxy-server=http://{}", proxy_addr(addr)))
        .args([
            // 既定では localhost 宛てがプロキシを通らず、記録されない
            "--proxy-bypass-list=<-loopback>",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-mode",
            "--disable-sync",
        ]);
    if temporary {
        cmd.arg(match browser {
            Browser::Chrome => "--incognito",
            Browser::Edge => "--inprivate",
        });
    }
    // Chromium はローカルの絶対パスをファイルとして開く。開始 URL は別タブに保つ。
    cmd.arg(dir.join(MARKER));
    cmd.arg(url);
    cmd
}

fn project_dir(base: &Path, project: &Path, created: u64) -> io::Result<PathBuf> {
    let project = project.canonicalize()?;
    let mut key = blake3::Hasher::new();
    key.update(project.as_os_str().as_encoded_bytes());
    key.update(&created.to_le_bytes());
    Ok(base.join(&key.finalize().to_hex()[..32]))
}

fn local_root() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")));
    base.filter(|d| d.is_absolute())
        .map(|p| p.join("pxproxy/browser"))
        .ok_or_else(|| "ブラウザ設定の保存先が見つかりません".into())
}

// Windows 版 Edge は起動用プロセスから別のプロセスに処理を引き継ぐ場合がある。
// pxproxy を先に閉じて再起動した場合も、ブラウザ自身のロックを尊重する。
#[cfg(windows)]
fn browser_busy(data: &Path) -> bool {
    match File::options().read(true).write(true).open(data.join("lockfile")) {
        Ok(_) => false,
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

#[cfg(not(windows))]
fn browser_busy(data: &Path) -> bool {
    data.join("SingletonLock").symlink_metadata().is_ok()
}

// pxproxy が先に終了したときの一時プロファイルは、同じ案件を開いたときに回収する。
fn cleanup_temporary(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("temporary-")
            || !entry.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let data = entry.path();
        let Ok(marker) = File::options().read(true).write(true).open(data.join(".pxproxy-temp")) else {
            continue;
        };
        if marker.try_lock().is_err() || browser_busy(&data) {
            continue;
        }
        if marker
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() >= 30)
        {
            drop(marker);
            if let Err(e) = fs::remove_dir_all(&data) {
                tracing::warn!("一時ブラウザの保存先を削除できません: {e}");
            }
        }
    }
}

// 起動中・初期化中のプロファイルは別の pxproxy からも操作しない。
fn lock(dir: &Path, profile: &Profile) -> Result<File, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let f = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(format!("{}.lock", profile.key())))
        .map_err(|e| e.to_string())?;
    f.try_lock()
        .map_err(|_| "このプロファイルは使用中です。先にブラウザを閉じてください".to_owned())?;
    if browser_busy(&dir.join(profile.key())) {
        return Err("ブラウザがこのプロファイルを使用中です".into());
    }
    Ok(f)
}

fn reset(dir: &Path, profile: &Profile) -> Result<(), String> {
    let _lock = lock(dir, profile)?;
    let target = dir.join(profile.key());
    if !target.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let base = dir.canonicalize().map_err(|e| e.to_string())?;
    if target.canonicalize().map_err(|e| e.to_string())? != base.join(profile.key()) {
        return Err("プロファイルの保存先がリンクのため初期化できません".into());
    }
    fs::remove_dir_all(target).map_err(|e| format!("初期化に失敗しました。ブラウザを閉じてください: {e}"))
}

#[derive(Default)]
pub(super) struct Launcher {
    project_name: String,
    dir: Option<PathBuf>,
    settings: Settings,
    editor: Option<Editor>,
    error: String,
    // ウィンドウを閉じた後でも、ブラウザの終了時に一時データの削除失敗を通知する。
    events: Arc<Mutex<Vec<String>>>,
}

struct Editor {
    settings: Settings,
    name: String,
    browser: Browser,
    confirm: Option<(Profile, bool)>,
    message: String,
}

impl Launcher {
    pub(super) fn open_project(&mut self, project: &px_store::Project) {
        self.close_project();
        self.project_name = project.manifest().name.clone();
        let result = local_root()
            .and_then(|base| {
                project_dir(&base, project.dir(), project.manifest().created_at).map_err(|e| e.to_string())
            })
            .and_then(|dir| Settings::load(&dir).map(|s| (dir, s)));
        match result {
            Ok((dir, settings)) => {
                let cleanup_dir = dir.clone();
                std::thread::spawn(move || cleanup_temporary(&cleanup_dir));
                self.dir = Some(dir);
                self.settings = settings;
            }
            Err(e) => self.error = e,
        }
    }

    pub(super) fn close_project(&mut self) {
        *self = Self::default();
    }

    fn launch(
        &self,
        profile: &Profile,
        temporary: bool,
        addr: SocketAddr,
        ctx: egui::Context,
    ) -> Result<String, String> {
        let dir = self.dir.as_ref().ok_or_else(|| self.error.clone())?;
        let exe = self.settings.executable(profile.browser)?;
        let url = start_url(&self.settings.url)?;
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let guard = if temporary { None } else { Some(lock(dir, profile)?) };
        let tmp = if temporary {
            Some(
                tempfile::Builder::new()
                    .prefix("temporary-")
                    .tempdir_in(dir)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let data = tmp
            .as_ref()
            .map_or_else(|| dir.join(profile.key()), |t| t.path().to_owned());
        fs::create_dir_all(&data).map_err(|e| e.to_string())?;
        let marker = if temporary {
            let f = File::create_new(data.join(".pxproxy-temp")).map_err(|e| e.to_string())?;
            f.lock().map_err(|e| e.to_string())?;
            Some(f)
        } else {
            None
        };
        let marker_file = tempfile::NamedTempFile::new_in(&data).map_err(|e| e.to_string())?;
        use std::io::Write;
        marker_file
            .as_file()
            .write_all(marker_page(&self.project_name, profile, addr).as_bytes())
            .map_err(|e| format!("ブラウザの識別タブを作成できません: {e}"))?;
        marker_file.persist(data.join(MARKER)).map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let profile_is_edge = profile.browser == Browser::Edge;
        let mut child = command(&exe, profile.browser, addr, &data, temporary, url)
            .spawn()
            .map_err(|e| format!("ブラウザを起動できません: {e}"))?;
        let events = self.events.clone();
        std::thread::spawn(move || {
            let status = child.wait();
            if cfg!(windows) && profile_is_edge && status.as_ref().is_ok_and(|s| s.success()) {
                while started.elapsed().as_secs() < 5 && !browser_busy(&data) {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
            }
            while browser_busy(&data) {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            drop(marker);
            let mut msg = match status {
                Ok(s) if s.success() => None,
                Ok(s) => Some(format!("ブラウザが異常終了しました: {s}")),
                Err(e) => Some(format!("ブラウザの終了確認に失敗しました: {e}")),
            };
            if let Some(tmp) = tmp
                && let Err(e) = tmp.close()
            {
                msg = Some(format!(
                    "一時プロファイルの削除に失敗しました: {} ({e})",
                    data.display()
                ));
            }
            drop(guard);
            if let Some(msg) = msg {
                events.lock().unwrap().push(msg);
                ctx.request_repaint();
            }
        });
        Ok(format!(
            "{}（{}）を起動しました　プロキシ {}",
            profile.browser.name(),
            profile.name,
            proxy_addr(addr)
        ))
    }
}
fn profile_form(ui: &mut egui::Ui, edit: &mut Editor) {
    ui.label("この案件専用です。HTTPS の記録には CA 証明書の信頼設定が必要です。");
    ui.label("案件を切り替える前に、起動したブラウザをすべて閉じてください。");
    ui.separator();
    ui.strong("起動設定");
    ui.horizontal(|ui| {
        ui.label("開始 URL");
        ui.add(
            egui::TextEdit::singleline(&mut edit.settings.url)
                .desired_width(380.)
                .hint_text("空欄で空白ページを開きます"),
        );
    });
    ui.weak("URL は端末内に保存されます。認証情報は含めないでください。");
    for b in BROWSERS {
        let field = &mut edit.settings.paths[b as usize];
        ui.horizontal(|ui| {
            ui.label(b.name());
            let detected = b
                .detect()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "未検出。実行ファイルを選択してください".into());
            ui.add(
                egui::TextEdit::singleline(field)
                    .desired_width(290.)
                    .hint_text(&detected),
            )
            .on_hover_text(detected);
            if ui.button("参照…").clicked() {
                let dialog = rfd::FileDialog::new();
                #[cfg(windows)]
                let dialog = dialog.add_filter("ブラウザ", &["exe"]);
                if let Some(p) = dialog.pick_file() {
                    *field = p.display().to_string();
                }
            }
            if ui.button("自動検出").clicked() {
                field.clear();
            }
        });
    }
    ui.separator();
    ui.strong("保存するプロファイル");
    ui.horizontal(|ui| {
        for b in BROWSERS {
            ui.selectable_value(&mut edit.browser, b, b.name());
        }
        ui.add(
            egui::TextEdit::singleline(&mut edit.name)
                .desired_width(180.)
                .hint_text("例　管理者、一般会員 A")
                .char_limit(40),
        );
        if ui.button("追加").clicked() {
            let name = edit.name.trim();
            if name.is_empty()
                || name == "標準"
                || name == "一時"
                || edit
                    .settings
                    .profiles
                    .iter()
                    .any(|p| p.browser == edit.browser && p.name == name)
            {
                edit.message = "標準・一時・登録済み以外の名前を指定してください".into();
            } else {
                edit.settings.profiles.push(Profile {
                    browser: edit.browser,
                    name: name.into(),
                });
                edit.message.clear();
                edit.name.clear();
            }
        }
    });
    let defaults = BROWSERS.map(|browser| Profile {
        browser,
        name: "標準".into(),
    });
    ui.add_enabled_ui(edit.confirm.is_none(), |ui| {
        egui::Grid::new("browser_profiles")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                for p in defaults.iter().chain(&edit.settings.profiles) {
                    ui.label(p.browser.name());
                    ui.label(&p.name);
                    if ui.button("初期化…").clicked() {
                        edit.confirm = Some((p.clone(), false));
                    }
                    if p.name != "標準" && ui.button("削除…").clicked() {
                        edit.confirm = Some((p.clone(), true));
                    }
                    ui.end_row();
                }
            });
    });
}

fn confirm_reset(ui: &mut egui::Ui, edit: &mut Editor, dir: &Path, settings: &mut Settings, status: &mut String) {
    if let Some((p, remove)) = edit.confirm.clone() {
        ui.separator();
        let action = if remove { "削除" } else { "初期化" };
        ui.colored_label(super::style::RED,format!("{} の「{}」の Cookie・履歴・キャッシュなど、プロファイル内の全データを直ちに消去します。元に戻せません。",p.browser.name(),p.name));
        ui.horizontal(|ui| {
            if ui.button("取り消す").clicked() {
                edit.confirm = None;
            }
            if ui.button(format!("{action}を実行")).clicked() {
                match reset(dir, &p) {
                    Ok(()) => {
                        if remove {
                            edit.settings
                                .profiles
                                .retain(|x| x.browser != p.browser || x.name != p.name);
                            let mut saved = settings.clone();
                            saved.profiles.retain(|x| x.browser != p.browser || x.name != p.name);
                            match saved.save(dir) {
                                Ok(()) => {
                                    *settings = saved;
                                    edit.message.clear();
                                }
                                Err(e) => edit.message = format!("データ消去後の設定保存に失敗しました: {e}"),
                            }
                        } else {
                            edit.message.clear();
                        }
                        edit.confirm = None;
                        *status = format!("{} を{action}しました", p.name);
                    }
                    Err(e) => edit.message = e,
                }
            }
        });
    }
    ui.separator();
}

impl PxApp {
    pub(super) fn browser_menu(&mut self, ui: &mut egui::Ui) {
        if let Some(msg) = self.browsers.events.lock().unwrap().pop() {
            self.status_message = msg;
        }
        let mut launch = None;
        ui.menu_button("ブラウザ起動", |ui| {
            if !self.browsers.error.is_empty() {
                ui.colored_label(super::style::RED, &self.browsers.error);
                return;
            }
            if self.proxy.is_none() {
                ui.weak("起動時にプロキシを開始します");
            }
            ui.strong("標準プロファイル");
            for b in BROWSERS {
                if ui.button(b.name()).clicked() {
                    launch = Some((
                        Profile {
                            browser: b,
                            name: "標準".into(),
                        },
                        false,
                    ));
                    ui.close();
                }
            }
            if !self.browsers.settings.profiles.is_empty() {
                ui.separator();
                ui.strong("案件のプロファイル");
                for p in &self.browsers.settings.profiles {
                    if ui.button(format!("{}　{}", p.browser.name(), p.name)).clicked() {
                        launch = Some((p.clone(), false));
                        ui.close();
                    }
                }
            }
            ui.separator();
            ui.strong("一時プロファイル");
            for b in BROWSERS {
                if ui
                    .button(format!("{}（一時）", b.name()))
                    .on_hover_text("起動ごとに分離し、ブラウザのプロセス終了時に削除します")
                    .clicked()
                {
                    launch = Some((
                        Profile {
                            browser: b,
                            name: "一時".into(),
                        },
                        true,
                    ));
                    ui.close();
                }
            }
            ui.separator();
            if ui.button("プロファイル管理・ブラウザ設定…").clicked() {
                self.browsers.editor = Some(Editor {
                    settings: self.browsers.settings.clone(),
                    browser: Browser::Chrome,
                    name: String::new(),
                    confirm: None,
                    message: String::new(),
                });
                ui.close();
            }
        })
        .response
        .on_hover_text("案件専用のブラウザを開きます。Windows のプロキシ設定は変更しません");
        if let Some((p, temp)) = launch {
            if let Err(e) = self.browsers.settings.executable(p.browser) {
                self.status_message = e;
                return;
            }
            if self.proxy.is_none() {
                self.start_proxy();
            }
            if let Some(proxy) = &self.proxy {
                self.status_message = self
                    .browsers
                    .launch(&p, temp, proxy.local_addr(), ui.ctx().clone())
                    .unwrap_or_else(|e| e);
            }
        }
    }

    /// HTML のレスポンスを別ウィンドウで表示する。既定は案件のログだけで表示し、対象には通信しない。
    /// `online` なら CSS などを対象から取得する。通信はプロキシを通すので、止まっていれば開始する。
    pub(super) fn show_html(&mut self, url: String, html: &crate::message_view::HtmlBody, online: bool) {
        let proxy = if online {
            if self.proxy.is_none() {
                self.start_proxy();
            }
            // 開始できなければ start_proxy が理由を表示している
            let Some(proxy) = &self.proxy else { return };
            Some(proxy_addr(proxy.local_addr()))
        } else {
            None
        };
        let page = crate::html_viewer::Page { url, content_type: html.content_type.clone(), body: html.bytes.clone() };
        let project = self.project.as_ref().map(|p| p.dir());
        self.status_message = match crate::html_viewer::open(&page, project, proxy) {
            Ok(()) if online => format!("画面を別ウィンドウで開きました（対象に接続）: {}", page.url),
            Ok(()) => format!("画面を別ウィンドウで開きました（記録のみ・対象には通信しません）: {}", page.url),
            Err(e) => e,
        };
    }

    pub(super) fn browser_window(&mut self, ctx: &egui::Context) {
        let Some(dir) = &self.browsers.dir else { return };
        let Some(edit) = &mut self.browsers.editor else { return };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        egui::Window::new("プロファイル管理・ブラウザ設定")
            .open(&mut open)
            .collapsible(false)
            .default_width(550.)
            .vscroll(true)
            .show(ctx, |ui| {
                profile_form(ui, edit);
                confirm_reset(ui, edit, dir, &mut self.browsers.settings, &mut self.status_message);
                ui.weak(format!("端末内の保存先（案件 ZIP には含みません）\n{}", dir.display()));
                if !edit.message.is_empty() {
                    ui.colored_label(super::style::RED, &edit.message);
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(edit.confirm.is_none(), egui::Button::new("設定を保存"))
                        .clicked()
                    {
                        match edit.settings.save(dir) {
                            Ok(()) => save = true,
                            Err(e) => edit.message = e,
                        }
                    }
                    cancel = ui.button("設定を閉じる").clicked();
                });
            });
        if save {
            self.browsers.settings = edit.settings.clone();
            self.status_message = "ブラウザ設定を保存しました".into();
        }
        if !open || save || cancel {
            self.browsers.editor = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_shows_launch_settings_as_text() {
        let profile = Profile {
            browser: Browser::Edge,
            name: "A & B</title>".into(),
        };
        let html = marker_page("<script>案</script>", &profile, "0.0.0.0:43210".parse().unwrap());
        assert!(html.contains("127.0.0.1:43210") && html.contains("Edge ／ A &amp; B&lt;/title&gt;"));
        assert!(html.contains("&lt;script&gt;案&lt;/script&gt;"));
        assert_eq!(html.matches("</title>").count(), 1);
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn arguments_use_bound_port_and_isolated_data() {
        for (input, expected) in [
            ("0.0.0.0:42609", "127.0.0.1:42609"),
            ("[::]:8080", "[::1]:8080"),
            ("127.0.0.2:7777", "127.0.0.2:7777"),
        ] {
            for browser in BROWSERS {
                let cmd = command(
                    Path::new("browser"),
                    browser,
                    input.parse().unwrap(),
                    Path::new("test dir"),
                    true,
                    "https://example.test/",
                );
                let args: Vec<_> = cmd.get_args().map(|x| x.to_str().unwrap()).collect();
                assert_eq!(Path::new(args[args.len() - 2]), Path::new("test dir").join(MARKER));
                assert!(args.contains(&format!("--proxy-server=http://{expected}").as_str()));
                assert!(args.contains(&"--proxy-bypass-list=<-loopback>"));
                assert!(args.contains(&"--user-data-dir=test dir"));
                assert!(args.contains(&if browser == Browser::Chrome {
                    "--incognito"
                } else {
                    "--inprivate"
                }));
                assert_eq!(args.last(), Some(&"https://example.test/"));
            }
        }
        assert_eq!(start_url(" ").unwrap(), "about:blank");
        for invalid in [
            "--help",
            "file:///private",
            "https://",
            "https://user:pass@host",
            "http://x\n--help",
        ] {
            assert!(start_url(invalid).is_err());
        }
    }

    #[test]
    fn temporary_cleanup_respects_locks_and_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let active = dir.join("temporary-active");
        let expired = dir.join("temporary-expired");
        let other = dir.join("temporary-unrelated");
        fs::create_dir(&other).unwrap();
        for data in [&active, &expired] {
            fs::create_dir(data).unwrap();
            let file = File::create_new(data.join(".pxproxy-temp")).unwrap();
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
                .unwrap();
        }
        let guard = File::open(active.join(".pxproxy-temp")).unwrap();
        guard.lock().unwrap();
        cleanup_temporary(dir);
        assert!(active.exists());
        assert!(other.exists());
        assert!(!expired.exists());
    }

    #[test]
    fn profile_data_is_local_isolated_and_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("local");
        let project = tmp.path().join("project");
        fs::create_dir(&project).unwrap();
        let dir = project_dir(&base, &project, 1).unwrap();
        assert_ne!(dir, project_dir(&base, &project, 2).unwrap());
        assert!(!dir.starts_with(&project));
        let p = Profile {
            browser: Browser::Chrome,
            name: "../管理者".into(),
        };
        let other = Profile {
            browser: Browser::Edge,
            ..p.clone()
        };
        assert_ne!(p.key(), other.key());
        assert_eq!(Path::new(&p.key()).components().count(), 1);
        let cfg = Settings {
            profiles: vec![p.clone()],
            url: "https://example.test".into(),
            ..Default::default()
        };
        cfg.save(&dir).unwrap();
        cfg.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir).unwrap().profiles[0].name, p.name);
        let held = lock(&dir, &p).unwrap();
        for profile in [&p, &other] {
            fs::create_dir(dir.join(profile.key())).unwrap();
            fs::write(dir.join(profile.key()).join("cookie"), b"sample").unwrap();
        }
        assert!(reset(&dir, &p).is_err());
        drop(held);
        reset(&dir, &p).unwrap();
        assert!(!dir.join(p.key()).exists());
        assert!(dir.join(other.key()).join("cookie").exists());
    }
}
