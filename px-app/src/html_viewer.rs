//! HTML のレスポンスを別ウィンドウ（WebView2）で画面として表示する。
//!
//! 本体とは別プロセス（`pxproxy --html-view <フォルダ>`）で開き、重いページや WebView2 の不具合が本体の描画（wgpu）に
//! 影響しないようにする。ページは `http://pxview.localhost/` から返し、相対パスは `<base>` で元の URL を基準にする。
//!
//! 既定は記録からの表示で、対象には一切通信しない（診断期間の後に開いても、許可の無いアクセスにならないように）。
//! CSS・画像・JS などは案件のログに記録した応答を返し、記録に無いものは表示しない（`recorded`）。
//! 対象に接続して表示するときだけ、CSS などをプロキシ経由で取得する（ログにも残る）。

mod recorded;

use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::window::{Icon, Window, WindowId};
use wry::http::{Response, header};
use wry::{WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows};

/// ビューアとして起動するときの最初の引数。
pub const ARG: &str = "--html-view";
/// 受け渡しフォルダの名前の先頭（ビューアはこれ以外のフォルダを消さない）
const DIR_PREFIX: &str = "pxproxy-view-";
const PROTOCOL: &str = "pxview";
/// 表示中のページのオリジン（WebView2 ではカスタムプロトコルがこう見える）
const OWN_ORIGIN: &str = "http://pxview.localhost/";

/// 表示するページ。
pub struct Page {
    /// 元の URL（相対パスの基準・タイトル）
    pub url: String,
    /// Content-Type ヘッダの値（charset を含む）
    pub content_type: String,
    /// Content-Encoding を展開した Body
    pub body: Arc<[u8]>,
}

/// 本体からビューアに渡す設定。
#[derive(Serialize, Deserialize)]
struct Meta {
    url: String,
    content_type: String,
    /// 対象に接続して表示するときに経由するプロキシ（127.0.0.1:8080 など）。None なら記録からの表示で、通信しない
    proxy: Option<String>,
    /// 記録からの表示で読む案件フォルダ
    project: Option<PathBuf>,
}

/// ページを一時フォルダに書き出し、ビューアを別プロセスで起動する。フォルダはビューアが読んだ後に消す。
/// `proxy` を渡したときだけ対象に接続する。渡さなければ `project` のログだけで表示する。
pub fn open(page: &Page, project: Option<&Path>, proxy: Option<SocketAddr>) -> Result<(), String> {
    let dir = tempfile::Builder::new().prefix(DIR_PREFIX).tempdir().map_err(|e| format!("一時フォルダを作れません: {e}"))?;
    let meta = Meta {
        url: page.url.clone(),
        content_type: page.content_type.clone(),
        proxy: proxy.map(|a| a.to_string()),
        project: project.map(Path::to_path_buf),
    };
    fs::write(dir.path().join("body"), &page.body).map_err(|e| e.to_string())?;
    fs::write(dir.path().join("meta.json"), serde_json::to_vec(&meta).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Command::new(exe).arg(ARG).arg(dir.path()).spawn().map_err(|e| format!("ビューアを起動できません: {e}"))?;
    // 起動できたらフォルダの後始末はビューアに任せる
    let _ = dir.keep();
    Ok(())
}

/// ビューアのプロセスとして動く。ウィンドウを閉じると戻る。
pub fn run(dir: &Path, icon: (Vec<u8>, u32, u32)) {
    if let Err(e) = run_inner(dir, icon) {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("pxproxy - 画面表示")
            .set_description(format!("画面を表示できませんでした。\n\n{e}"))
            .show();
    }
}

fn run_inner(dir: &Path, icon: (Vec<u8>, u32, u32)) -> Result<(), String> {
    let (meta, body) = take_page(dir)?;
    #[cfg(target_env = "gnu")]
    load_webview2_loader()?;
    let event_loop = EventLoop::new().map_err(|e| e.to_string())?;
    let icon = Icon::from_rgba(icon.0, icon.1, icon.2).ok();
    let mut app = Viewer { meta, body: Arc::from(body), icon, state: None, error: None };
    event_loop.run_app(&mut app).map_err(|e| e.to_string())?;
    app.error.map_or(Ok(()), Err)
}

/// 受け渡しフォルダを読んで消す。本体が作ったフォルダ以外は触らない。
fn take_page(dir: &Path) -> Result<(Meta, Vec<u8>), String> {
    let ours = dir.parent().is_some_and(|p| same_dir(p, &std::env::temp_dir()))
        && dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(DIR_PREFIX));
    if !ours {
        return Err(format!("表示するページのフォルダではありません: {}", dir.display()));
    }
    let meta = fs::read(dir.join("meta.json")).map_err(|e| format!("ページの設定を読めません: {e}"))?;
    let meta: Meta = serde_json::from_slice(&meta).map_err(|e| format!("ページの設定が不正です: {e}"))?;
    let body = fs::read(dir.join("body")).map_err(|e| format!("ページを読めません: {e}"))?;
    let _ = fs::remove_file(dir.join("meta.json"));
    let _ = fs::remove_file(dir.join("body"));
    let _ = fs::remove_dir(dir);
    Ok((meta, body))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// ウィンドウと WebView。WebView を先に破棄する（フィールドの宣言順）。
struct Shown {
    _webview: WebView,
    _context: WebContext,
    _window: Rc<Window>,
}

struct Viewer {
    meta: Meta,
    body: Arc<[u8]>,
    icon: Option<Icon>,
    state: Option<Shown>,
    error: Option<String>,
}

impl ApplicationHandler for Viewer {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.state.is_some() {
            return;
        }
        match self.show(event_loop) {
            Ok(s) => self.state = Some(s),
            Err(e) => {
                self.error = Some(e);
                event_loop.exit();
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        if let WindowEvent::CloseRequested = event {
            self.state = None;
            event_loop.exit();
        }
    }
}

impl Viewer {
    fn show(&self, event_loop: &ActiveEventLoop) -> Result<Shown, String> {
        let online = self.meta.proxy.is_some();
        // 記録からの表示で案件を読めなくても、ページ自体は表示する（CSS などが欠けるだけ）
        let reader = if online { None } else { self.meta.project.as_deref().and_then(|p| px_store::Project::open_reader(p).ok()) };
        let mode = match (online, &reader) {
            (true, _) => "対象に接続",
            (false, Some(_)) => "記録のみ・通信なし",
            (false, None) => "通信なし・ログを読めません",
        };
        let base_title = format!("プレビュー（{mode}） - {}", self.meta.url);
        let attrs = Window::default_attributes()
            .with_title(&base_title)
            .with_inner_size(winit::dpi::LogicalSize::new(1200.0, 850.0))
            .with_window_icon(self.icon.clone());
        let window = Rc::new(event_loop.create_window(attrs).map_err(|e| e.to_string())?);

        let mut context = WebContext::new(Some(data_dir(self.meta.proxy.as_deref())?));
        let page = with_base(&self.body, &self.meta.url);
        let content_type = self.meta.content_type.clone();
        let title_window = Rc::clone(&window);
        let mut builder = WebViewBuilder::new_with_web_context(&mut context);
        if !online {
            // UDP は起動引数でも止めているが、重ねて API ごと消す（Windows では iframe にも入る）
            builder = builder.with_initialization_script(NO_WEBRTC);
        }
        let webview = builder
            .with_additional_browser_args(browser_args(self.meta.proxy.as_deref()))
            .with_incognito(true)
            .with_devtools(true)
            .with_custom_protocol(PROTOCOL.into(), move |_id, req| {
                let res = if req.uri().path() == "/" {
                    Response::builder()
                        .header(header::CONTENT_TYPE, content_type.as_str())
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Cow::Owned(page.clone()))
                } else {
                    Response::builder().status(404).body(Cow::Borrowed(&[][..]))
                };
                res.unwrap_or_else(|_| Response::new(Cow::Borrowed(&[][..])))
            })
            .with_document_title_changed_handler(move |title| {
                let title = title.trim();
                if !title.is_empty() && !title.starts_with("pxview.localhost") {
                    title_window.set_title(&format!("{title} - {base_title}"));
                }
            })
            .build(&*window)
            .map_err(|e| format!("WebView2 を開けません（WebView2 Runtime が必要です）: {e}"))?;
        // 横取りを設定してからページを開く（最初の読み込みから記録で答える）
        if !online {
            recorded::attach(&webview, reader, OWN_ORIGIN)?;
        }
        // load_url はカスタムプロトコルの URL を WebView2 での形（http://pxview.localhost/）に直さないので、直した形で開く
        webview.load_url(OWN_ORIGIN).map_err(|e| e.to_string())?;
        Ok(Shown { _webview: webview, _context: context, _window: window })
    }
}

/// ビューアが使う端末側のフォルダ（%LOCALAPPDATA%/pxproxy/viewer）。
fn local_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or("LOCALAPPDATA がありません")?;
    Ok(base.join("pxproxy/viewer"))
}

/// GNU ビルドでは WebView2Loader.dll を遅延読み込みにしている（build.rs）。埋め込んだ DLL を書き出して先に読み込み、
/// wry が初めて呼んだときにこれが使われるようにする。本体のプロセスでは読み込まないので、DLL が無くても起動できる。
#[cfg(target_env = "gnu")]
fn load_webview2_loader() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    const DLL: &[u8] = include_bytes!("../assets/webview2/WebView2Loader.dll");
    let hash = blake3::hash(DLL).to_hex();
    let dir = local_dir()?.join(format!("loader-{}", &hash[..16]));
    let path = dir.join("WebView2Loader.dll");
    if fs::read(&path).ok().as_deref() != Some(DLL) {
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|e| e.to_string())?;
        fs::write(tmp.path(), DLL).map_err(|e| e.to_string())?;
        // 別のビューアが同時に書いて使用中なら、その DLL を使う
        if let Err(e) = tmp.persist(&path)
            && fs::read(&path).ok().as_deref() != Some(DLL)
        {
            return Err(format!("{}: {}", path.display(), e.error));
        }
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: NUL 終端したパス。読み込んだ DLL はプロセスの終了まで解放しない
    let module = unsafe { windows_sys::Win32::System::LibraryLoader::LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        return Err(format!("{} を読み込めません: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(())
}

/// WebView2 のデータフォルダ。同じフォルダを違う起動引数（プロキシ）で同時に使えないため、プロキシごとに分ける。
fn data_dir(proxy: Option<&str>) -> Result<PathBuf, String> {
    let key = proxy.map(|p| p.replace([':', '[', ']', '.'], "_")).unwrap_or_else(|| "offline".into());
    let dir = local_dir()?.join(key);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// 記録からの表示で、ページから WebRTC（プロキシを通らない UDP）を使えなくする。
const NO_WEBRTC: &str = "for (const k of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'RTCIceCandidate', 'RTCSessionDescription']) \
    { try { Object.defineProperty(window, k, { value: undefined, writable: false, configurable: false }); } catch (e) {} }";

/// 記録からの表示で使う、待ち受けの無いプロキシ。横取りできなかった通信はここで接続を拒否されて終わる。
/// 同じデータフォルダを違う起動引数で同時に使えないため、固定のポートにする。
const BLACKHOLE_PROXY: &str = "127.0.0.1:9";

/// WebView2 の起動引数。wry の既定の引数に、プロキシと証明書エラーの無視を足す。
/// Edge 自身の通信（拡張機能・更新・設定の取得など）は止める（ログに混ざらないように、また記録からの表示で外に出ないように）。
///
/// `proxy` が None（記録からの表示）なら、対象に届く経路をすべて塞ぐ:
/// すべての通信（localhost を含む）を待ち受けの無いプロキシに向け、名前解決も失敗させ、WebRTC の UDP も止める。
/// 通常の読み込みは `recorded` がその前に横取りして記録から答える。
fn browser_args(proxy: Option<&str>) -> String {
    let mut args = String::from(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
         --disable-background-networking --disable-component-update --disable-extensions --disable-domain-reliability --no-pings",
    );
    match proxy {
        // HTTPS は pxproxy の CA で中継されるため、CA を Windows に入れていなくても表示できるようにする
        Some(p) => args.push_str(&format!(" --ignore-certificate-errors --proxy-server=http://{p}")),
        None => args.push_str(&format!(
            " --proxy-server=http://{BLACKHOLE_PROXY} --proxy-bypass-list=<-loopback> --host-resolver-rules=\"MAP * ~NOTFOUND\" \
             --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp"
        )),
    }
    args
}

/// 相対パスを元の URL で解決するよう `<base>` を入れる。既に `<base` があるページはそのまま返す。
/// Shift_JIS などでもタグは ASCII なので、バイト列のまま探す。
fn with_base(html: &[u8], url: &str) -> Vec<u8> {
    let lower = html[..html.len().min(256 * 1024)].to_ascii_lowercase();
    if find_tag(&lower, b"<base", 0).is_some() {
        return html.to_vec();
    }
    let at = [&b"<head"[..], b"<html"]
        .iter()
        .find_map(|tag| find_tag(&lower, tag, 0).and_then(|i| lower[i..].iter().position(|&b| b == b'>').map(|e| i + e + 1)))
        .or_else(|| {
            let start = lower.iter().position(|b| !b.is_ascii_whitespace())?;
            lower[start..].starts_with(b"<!doctype").then(|| lower[start..].iter().position(|&b| b == b'>').map(|e| start + e + 1))?
        })
        .unwrap_or(0);
    let tag = format!("<base href=\"{}\">", escape_attr(url));
    let mut out = Vec::with_capacity(html.len() + tag.len());
    out.extend_from_slice(&html[..at]);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&html[at..]);
    out
}

/// `tag`（`<head` など）の後が名前の区切りになっている位置。
fn find_tag(lower: &[u8], tag: &[u8], from: usize) -> Option<usize> {
    let mut from = from;
    while let Some(i) = lower[from..].windows(tag.len()).position(|w| w == tag).map(|i| i + from) {
        if matches!(lower.get(i + tag.len()), Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

/// 記録した宛先とリクエストターゲットから URL を作る。
pub fn page_url(scheme: &str, host: &str, port: u16, target: &str) -> String {
    let origin = px_store::url::origin(scheme, host, port);
    if target.contains("://") {
        target.to_string()
    } else if target.starts_with('/') {
        format!("{origin}{target}")
    } else {
        format!("{origin}/{target}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn based(html: &str) -> String {
        String::from_utf8(with_base(html.as_bytes(), "https://a.test/x/?q=1&r=\"2\"")).unwrap()
    }

    #[test]
    fn base_goes_after_head_or_html_or_doctype() {
        let tag = "<base href=\"https://a.test/x/?q=1&amp;r=&quot;2&quot;\">";
        assert_eq!(based("<!DOCTYPE html><HTML lang=ja><Head class=a><title>t</title>"), format!("<!DOCTYPE html><HTML lang=ja><Head class=a>{tag}<title>t</title>"));
        assert_eq!(based("<html><header>x</header>"), format!("<html>{tag}<header>x</header>"));
        assert_eq!(based("  <!doctype html><p>x"), format!("  <!doctype html>{tag}<p>x"));
        assert_eq!(based("<p>x"), format!("{tag}<p>x"));
        assert_eq!(based("<head><base href=/y/>"), "<head><base href=/y/>");
        // <basefont> は <base> ではない
        assert!(based("<head><basefont>").contains(tag));
    }

    #[test]
    fn offline_args_close_every_route() {
        let offline = browser_args(None);
        for guard in ["--proxy-server=http://127.0.0.1:9", "<-loopback>", "MAP * ~NOTFOUND", "disable_non_proxied_udp", "--disable-background-networking"] {
            assert!(offline.contains(guard), "{guard}");
        }
        assert!(!offline.contains("--ignore-certificate-errors"));
        let online = browser_args(Some("127.0.0.1:8080"));
        assert!(online.contains("--proxy-server=http://127.0.0.1:8080") && !online.contains("~NOTFOUND"));
    }

    #[test]
    fn url_from_target() {
        assert_eq!(page_url("https", "a.test", 443, "/p?q"), "https://a.test/p?q");
        assert_eq!(page_url("http", "a.test", 8080, "/"), "http://a.test:8080/");
        assert_eq!(page_url("http", "a.test", 80, "http://b.test/z"), "http://b.test/z");
    }

    #[test]
    fn only_our_temp_folder_is_consumed() {
        let other = tempfile::tempdir().unwrap();
        fs::write(other.path().join("body"), b"x").unwrap();
        assert!(take_page(other.path()).is_err());
        assert!(other.path().join("body").exists());

        let ours = tempfile::Builder::new().prefix(DIR_PREFIX).tempdir().unwrap().keep();
        let meta = Meta { url: "https://a.test/".into(), content_type: "text/html".into(), proxy: None, project: None };
        fs::write(ours.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
        fs::write(ours.join("body"), b"<p>").unwrap();
        let (m, body) = take_page(&ours).unwrap();
        assert_eq!((m.url.as_str(), body.as_slice()), ("https://a.test/", &b"<p>"[..]));
        assert!(!ours.exists());
    }
}
