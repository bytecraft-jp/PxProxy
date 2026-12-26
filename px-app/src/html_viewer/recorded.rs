//! 記録からの表示: ページが読み込む URL を通信する前に横取りし、案件のログに記録した応答を返す。
//! 記録に無いものは返さない（取りに行かない）。横取りできない通信（WebSocket など）は、起動引数で塞いでいる。

use px_store::{Reader, decode_content, header_value};
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{WebResourceRequestedEventHandler, take_pwstr};
use windows::Win32::UI::Shell::SHCreateMemStream;
use windows::core::{HSTRING, Interface, PWSTR};
use wry::WebViewExtWindows;

/// 横取りしたリクエストへの応答。
#[derive(Debug)]
pub(super) struct Reply {
    pub status: u16,
    pub reason: &'static str,
    /// 1 行に 1 つ（`名前: 値`）
    pub headers: String,
    pub body: Vec<u8>,
}

/// WebView のすべての http / https の読み込みを横取りする。`own` で始まる URL（表示中のページ）は wry に任せる。
pub(super) fn attach(webview: &wry::WebView, reader: Option<Reader>, own: &'static str) -> Result<(), String> {
    let core = webview.webview();
    let env = webview.environment();
    let filter = HSTRING::from("*");
    // SAFETY: WebView2 の COM 呼び出し。UI スレッドで、生きている WebView に対して行う
    unsafe {
        // iframe・Worker の読み込みも対象にする（古い Runtime では文書からの読み込みだけ）
        match core.cast::<ICoreWebView2_22>() {
            Ok(c) => c.AddWebResourceRequestedFilterWithRequestSourceKinds(
                &filter,
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            ),
            Err(_) => core.AddWebResourceRequestedFilter(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL),
        }
        .map_err(|e| format!("通信の横取りを設定できません: {e}"))?;
    }
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        // SAFETY: イベント引数は呼び出しの間有効。PWSTR は take_pwstr が解放する
        unsafe {
            let request = args.Request()?;
            let mut uri = PWSTR::null();
            request.Uri(&mut uri)?;
            let uri = take_pwstr(uri);
            if uri.starts_with(own) {
                return Ok(());
            }
            let mut method = PWSTR::null();
            request.Method(&mut method)?;
            let reply = reply(reader.as_ref(), &take_pwstr(method), &uri);
            let stream = if reply.body.is_empty() { None } else { SHCreateMemStream(Some(&reply.body)) };
            let response = env.CreateWebResourceResponse(
                stream.as_ref(),
                i32::from(reply.status),
                &HSTRING::from(reply.reason),
                &HSTRING::from(reply.headers),
            )?;
            args.SetResponse(&response)
        }
    }));
    let mut token = 0;
    // SAFETY: 上と同じ
    unsafe { core.add_WebResourceRequested(&handler, &mut token) }.map_err(|e| format!("通信の横取りを設定できません: {e}"))
}

/// リクエストに記録から答える。
pub(super) fn reply(reader: Option<&Reader>, method: &str, url: &str) -> Reply {
    let head_only = method.eq_ignore_ascii_case("HEAD");
    if !method.eq_ignore_ascii_case("GET") && !head_only {
        return missing(url, &format!("記録からの表示では {method} は送りません"));
    }
    let Some(reader) = reader else {
        return missing(url, "案件のログを読めないため、記録から返せません");
    };
    let Some((scheme, host, port, path)) = split_url(url) else {
        return missing(url, "http / https 以外の URL です");
    };
    let without_fragment = url.split('#').next().unwrap_or(url);
    // 記録のリクエストターゲットは通常 /path?query、HTTP のプロキシ経由では URL 全体のこともある
    let found = reader.recorded_response(&scheme, &host, port, &[&path, without_fragment]).ok().flatten();
    let Some((head, body)) = found else {
        return missing(url, "この URL の応答は記録にありません（対象には通信しません）");
    };
    let head = String::from_utf8_lossy(&head);
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    let encoding = header_value(&head, "content-encoding").unwrap_or_default().to_ascii_lowercase();
    let body = match decode_content(&encoding, &body) {
        Ok(Some(decoded)) => decoded,
        _ => body,
    };
    // 表示中のページ（pxview.localhost）からの fetch も通るように、オリジンの制限は外す
    let mut headers = String::from("Access-Control-Allow-Origin: *\nCache-Control: no-store\n");
    for name in ["Content-Type", "Location"] {
        if let Some(v) = header_value(&head, name) {
            headers.push_str(&format!("{name}: {v}\n"));
        }
    }
    Reply { status, reason: "Recorded", headers, body: if head_only { Vec::new() } else { body } }
}

/// 記録に無いときの応答。ページとして開いたときに理由が分かるよう、短い HTML を返す。
fn missing(url: &str, why: &str) -> Reply {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let body = format!(
        "<!DOCTYPE html><meta charset=utf-8><title>記録なし</title><body style=\"font-family:sans-serif;color:#555\"><p>{}</p><p><code>{}</code></p>",
        esc(why),
        esc(url)
    );
    Reply {
        status: 404,
        reason: "Not Recorded",
        headers: "Content-Type: text/html; charset=utf-8\nCache-Control: no-store\nAccess-Control-Allow-Origin: *\nAccess-Control-Expose-Headers: X-Pxproxy\nX-Pxproxy: not-recorded\n".into(),
        body: body.into_bytes(),
    }
}

/// URL を (scheme, host, port, /path?query) に分ける。フラグメントは除く。
fn split_url(url: &str) -> Option<(String, String, u16, String)> {
    let url = url.split('#').next()?;
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (authority, path) = rest.find(['/', '?']).map_or((rest, ""), |i| rest.split_at(i));
    let authority = authority.rsplit('@').next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(p) if !p.is_empty() => p.parse().ok()?,
        _ => default_port,
    };
    let path = match path {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    Some((scheme, host.to_ascii_lowercase(), port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_urls() {
        let s = |u: &str| split_url(u).map(|(a, b, c, d)| format!("{a} {b} {c} {d}"));
        assert_eq!(s("https://A.test/x/y?q=1#f").as_deref(), Some("https a.test 443 /x/y?q=1"));
        assert_eq!(s("http://u:p@a.test:8080").as_deref(), Some("http a.test 8080 /"));
        assert_eq!(s("http://a.test?q").as_deref(), Some("http a.test 80 /?q"));
        assert_eq!(s("https://[::1]:8443/p").as_deref(), Some("https ::1 8443 /p"));
        assert_eq!(s("ws://a.test/"), None);
        assert_eq!(s("https://a.test:x/"), None);
    }

    #[test]
    fn replies_only_from_the_log() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("v.pxproj");
        let project = px_store::Project::create(&dir, None).unwrap();
        let sink = project.sink();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, b"body{color:red}").unwrap();
        sink.submit(px_store::NewFlow {
            source: px_store::FlowSource::Proxy,
            started_at_us: 1,
            duration_us: 1,
            scheme: "https".into(),
            host: "a.test".into(),
            port: 443,
            method: "GET".into(),
            target: "/s.css?v=1".into(),
            status: Some(200),
            req_head: b"GET /s.css?v=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            req_body: Vec::new(),
            res_head: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Encoding: gzip\r\nSet-Cookie: s=1\r\n\r\n".to_vec()),
            res_body: gz.finish().unwrap(),
            error: None,
            orig_request: None,
            orig_response: None,
            req_body_total: None,
            res_body_total: None,
            timing: None,
        });
        drop(sink);
        let reader = project.reader().unwrap();
        for _ in 0..100 {
            if reader.count().unwrap() == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let ro = px_store::Project::open_reader(&dir).unwrap();

        let r = reply(Some(&ro), "GET", "https://a.test/s.css?v=1#x");
        assert_eq!((r.status, r.body.as_slice()), (200, &b"body{color:red}"[..]));
        assert!(r.headers.contains("Content-Type: text/css"));
        assert!(!r.headers.contains("Content-Encoding") && !r.headers.contains("Set-Cookie"));
        assert!(reply(Some(&ro), "HEAD", "https://a.test/s.css?v=1").body.is_empty());

        for (method, url) in [("GET", "https://a.test/other"), ("POST", "https://a.test/s.css?v=1"), ("GET", "http://a.test/s.css?v=1")] {
            let r = reply(Some(&ro), method, url);
            assert_eq!(r.status, 404, "{method} {url}");
            assert!(r.headers.contains("X-Pxproxy: not-recorded"));
        }
        assert_eq!(reply(None, "GET", "https://a.test/s.css?v=1").status, 404);
    }
}
