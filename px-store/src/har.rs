//! HAR (HTTP Archive 1.2) の書き出しと取り込み。
//!
//! 書き出しでは、Body は Content-Encoding を展開して `content.text` に入れる（UTF-8 でなければ base64）。
//! 取り込みでは、HAR の Body は展開済みなので、展開できない Content-Encoding ヘッダは外して記録する。

use std::collections::HashMap;
use std::io::Write;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::codec::{base64_decode, base64_encode, url_decode};
use crate::content_encoding::decode_content;
use crate::headers::{header_value, header_values};
use crate::model::{FlowDetail, FlowSource, NewFlow, Timing};
use crate::project::Progress;
use crate::reader::Reader;
use crate::url::{authority, origin};
use crate::writer::FlowSink;
use crate::{Result, StoreError};

/// `ids` の通信を HAR として `out` に書く。TLS パススルーは中身が無いので含めない。書いた件数を返す。
pub(crate) fn write(reader: &Reader, ids: &[i64], out: impl Write, progress: Progress<'_>, overview: bool) -> Result<usize> {
    let mut aliases = overview.then(Overview::default);
    let mut out = std::io::BufWriter::new(out);
    write!(
        out,
        r#"{{"log":{{"version":"1.2","creator":{{"name":"pxproxy","version":"{}"}},"pages":[],"entries":["#,
        env!("CARGO_PKG_VERSION")
    )?;
    let total = ids.len() as u64;
    let mut written = 0;
    for (i, id) in ids.iter().enumerate() {
        if !progress(i as u64, total) {
            return Err(StoreError::Cancelled);
        }
        let Some(d) = (if overview { reader.analysis_detail(*id, false, false)? } else { reader.detail(*id)? }) else { continue };
        if d.summary.source == FlowSource::Tunnel {
            continue;
        }
        if written > 0 {
            out.write_all(b",")?;
        }
        let mut value = match &mut aliases {
            Some(a) => a.entry(&d),
            None => entry(&d),
        };
        if d.summary.source == FlowSource::Import {
            let [req,res] = reader.har_http2(*id)?;
            if req { value["request"]["httpVersion"] = json!("HTTP/2"); }
            if res { value["response"]["httpVersion"] = json!("HTTP/2"); }
        }
        serde_json::to_writer(&mut out, &value).map_err(|e| StoreError::Invalid(e.to_string()))?;
        written += 1;
    }
    out.write_all(b"]}}")?;
    out.flush()?;
    progress(total, total);
    Ok(written)
}

/// HAR を読んで `sink` に記録する（開始時刻の順）。記録した件数を返す。
pub(crate) fn import(src: &[u8], sink: &FlowSink, progress: Progress<'_>) -> Result<usize> {
    let har: Value = serde_json::from_slice(src).map_err(|e| StoreError::Invalid(format!("HAR を読めません: {e}")))?;
    let entries = har
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::Invalid("HAR ではありません（log.entries がありません）".into()))?;
    let mut flows = Vec::with_capacity(entries.len());
    let total = entries.len() as u64;
    for (i, e) in entries.iter().enumerate() {
        if !progress(i as u64, total) {
            return Err(StoreError::Cancelled);
        }
        if let Some(f) = flow_from_entry(e) {
            let h2 = |side: &str| matches!(str_of(&e[side],"httpVersion").to_ascii_lowercase().as_str(),"http/2" | "http/2.0" | "h2");
            flows.push((f, u8::from(h2("request")) | (u8::from(h2("response")) << 1)));
        }
    }
    flows.sort_by_key(|((f, _),_)| f.started_at_us);
    let n = flows.len();
    for ((flow, note), h2) in flows {
        let id = sink.submit_with_protocol(flow, h2);
        if let Some(note) = note {
            sink.set_note(id, &note);
        }
    }
    progress(total, total);
    Ok(n)
}

// ---- 書き出し --------------------------------------------------------------

#[derive(Default)]
struct Overview {
    hosts: HashMap<(String, u16), usize>,
    paths: HashMap<(usize, String), usize>,
    first_us: Option<i64>,
}

impl Overview {
    // 通常の HAR から項目を削る方式では、新しい項目から情報が漏れる。許可した値だけで作る。
    fn entry(&mut self, d: &FlowDetail) -> Value {
        let s = &d.summary;
        let next = self.hosts.len() + 1;
        let host = *self.hosts.entry((s.host.to_ascii_lowercase(), s.port)).or_insert(next);
        let path = s.target.split(['?', '#']).next().unwrap_or_default();
        let next = self.paths.len() + 1;
        let route = self.paths.entry((host, path.to_owned())).or_insert(next);
        let scheme = if s.scheme.eq_ignore_ascii_case("https") { "https" } else { "http" };
        let method = match s.method.as_str() {
            m @ ("GET" | "POST" | "PUT" | "HEAD" | "OPTIONS" | "PATCH" | "DELETE" | "CONNECT" | "TRACE") => m,
            _ => "OTHER",
        };
        let version = |v: &str| match v {
            "HTTP/1.0" => "HTTP/1.0",
            "HTTP/1.1" => "HTTP/1.1",
            _ => "",
        };
        let req = version(start_line(&String::from_utf8_lossy(&d.req_head)).2);
        let res = d.res_head.as_ref().map_or("", |h| version(start_line(&String::from_utf8_lossy(h)).0));
        let offset = s.started_at_us.saturating_sub(*self.first_us.get_or_insert(s.started_at_us));
        json!({
            "_pxproxy": {"overview": true},
            "startedDateTime": iso_time(946_684_800_000_000_i64.saturating_add(offset)),
            "time": ms(s.duration_us),
            "timings": timings(d.timing.as_ref(), s.duration_us),
            "cache": {},
            "request": {
                "method": method, "url": format!("{scheme}://host-{host}.invalid/path-{route}"),
                "httpVersion": req, "headers": [], "cookies": [], "queryString": [],
                "headersSize": -1, "bodySize": s.req_body_len,
            },
            "response": {
                "status": s.status.unwrap_or(0), "statusText": "", "httpVersion": res,
                "headers": [], "cookies": [], "redirectURL": "", "headersSize": -1,
                "bodySize": if d.res_head.is_some() { s.res_body_len } else { -1 },
                "content": {"size": 0, "mimeType": ""},
            },
        })
    }
}

fn entry(d: &FlowDetail) -> Value {
    let s = &d.summary;
    let req_head = String::from_utf8_lossy(&d.req_head);
    let (_, _, req_version) = start_line(&req_head);
    let url = url_of(&s.scheme, &s.host, s.port, &s.target);
    let mut request = json!({
        "method": s.method,
        "url": url,
        "httpVersion": req_version,
        "cookies": request_cookies(&req_head),
        "headers": header_list(&req_head),
        "queryString": query_string(&s.target),
        "headersSize": d.req_head.len(),
        "bodySize": s.req_body_len,
    });
    if !d.req_body.is_empty() {
        let mime = header_value(&req_head, "content-type").unwrap_or("").to_string();
        let mut post = Map::new();
        post.insert("mimeType".into(), mime.into());
        match std::str::from_utf8(&d.req_body) {
            Ok(t) => {
                post.insert("text".into(), t.into());
            }
            Err(_) => {
                post.insert("text".into(), base64_encode(&d.req_body, false).into());
                post.insert("encoding".into(), "base64".into());
            }
        }
        request["postData"] = Value::Object(post);
    }

    let response = match &d.res_head {
        Some(h) => {
            let head = String::from_utf8_lossy(h);
            let (version, status, reason) = start_line(&head);
            let encoding = header_value(&head, "content-encoding").unwrap_or_default().to_ascii_lowercase();
            let decoded = decode_content(&encoding, &d.res_body).ok().flatten();
            let body = decoded.as_deref().unwrap_or(&d.res_body);
            let mut content = Map::new();
            content.insert("size".into(), body.len().into());
            if decoded.is_some() {
                content.insert("compression".into(), (body.len() as i64 - d.res_body.len() as i64).into());
            }
            content.insert("mimeType".into(), header_value(&head, "content-type").unwrap_or("").into());
            if !body.is_empty() {
                match std::str::from_utf8(body) {
                    Ok(t) => {
                        content.insert("text".into(), t.into());
                    }
                    Err(_) => {
                        content.insert("text".into(), base64_encode(body, false).into());
                        content.insert("encoding".into(), "base64".into());
                    }
                }
            }
            json!({
                "status": status.parse::<u16>().ok().or(s.status).unwrap_or(0),
                "statusText": reason,
                "httpVersion": version,
                "cookies": response_cookies(&head),
                "headers": header_list(&head),
                "content": content,
                "redirectURL": header_value(&head, "location").unwrap_or(""),
                "headersSize": h.len(),
                "bodySize": s.res_body_len,
            })
        }
        None => json!({
            "status": 0,
            "statusText": "",
            "httpVersion": "",
            "cookies": [],
            "headers": [],
            "content": {"size": 0, "mimeType": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        }),
    };

    let mut e = json!({
        "startedDateTime": iso_time(s.started_at_us),
        "time": ms(s.duration_us),
        "request": request,
        "response": response,
        "cache": {},
        "timings": timings(d.timing.as_ref(), s.duration_us),
    });
    if let Some(n) = &s.note {
        e["comment"] = n.as_str().into();
    }
    if let Some(err) = &s.error {
        // Chrome の HAR と同じ名前
        e["_error"] = err.as_str().into();
    }
    let mut px = json!({"id": s.id, "source": source_name(s.source)});
    if s.truncated != 0 {
        px["truncated"] = true.into();
    }
    e["_pxproxy"] = px;
    e
}

fn source_name(s: FlowSource) -> &'static str {
    match s {
        FlowSource::Proxy => "proxy",
        FlowSource::Repeater => "repeater",
        FlowSource::Intruder => "intruder",
        FlowSource::Tunnel => "tunnel",
        FlowSource::Mock => "mock",
        FlowSource::Import => "import",
        FlowSource::AccessCheck => "access-check",
        FlowSource::Check => "check",
    }
}

fn ms(us: i64) -> f64 {
    us as f64 / 1000.0
}

/// HAR の timings。測っていなければ全体を wait にする。connect は ssl を含める（HAR の決まり）。
fn timings(t: Option<&Timing>, total_us: i64) -> Value {
    let Some(t) = t else {
        return json!({"blocked": -1, "dns": -1, "connect": -1, "ssl": -1, "send": 0, "wait": ms(total_us), "receive": 0});
    };
    let opt = |v: Option<i64>| v.map_or(-1.0, ms);
    let connect = t.connect_us.map(|c| c + t.tls_us.unwrap_or(0));
    json!({
        "blocked": ms(t.blocked_us),
        "dns": opt(t.dns_us),
        "connect": opt(connect),
        "ssl": opt(t.tls_us),
        "send": ms(t.send_us),
        "wait": ms(t.wait_us),
        "receive": ms(t.receive_us),
    })
}

fn iso_time(us: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

fn url_of(scheme: &str, host: &str, port: u16, target: &str) -> String {
    if target.starts_with('/') {
        format!("{}{target}", origin(scheme, host, port))
    } else if target.contains("://") {
        target.to_string()
    } else {
        format!("{}/{target}", origin(scheme, host, port))
    }
}

/// 開始行を 3 つに分ける。リクエストなら (メソッド, ターゲット, バージョン)、レスポンスなら (バージョン, ステータス, 理由)。
fn start_line(head: &str) -> (&str, &str, &str) {
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.splitn(3, ' ');
    (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("").trim_end())
}

fn header_list(head: &str) -> Value {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| json!({"name": n.trim(), "value": v.trim()}))
        .collect()
}

fn request_cookies(head: &str) -> Value {
    header_values(head, "cookie")
        .flat_map(|v| v.split(';'))
        .filter_map(|c| {
            let c = c.trim();
            if c.is_empty() {
                return None;
            }
            let (n, v) = c.split_once('=').unwrap_or((c, ""));
            Some(json!({"name": n, "value": v}))
        })
        .collect()
}

fn response_cookies(head: &str) -> Value {
    header_values(head, "set-cookie")
        .map(|v| {
            let mut attrs = v.split(';');
            let first = attrs.next().unwrap_or("").trim();
            let (n, val) = first.split_once('=').unwrap_or((first, ""));
            let mut c = json!({"name": n.trim(), "value": val.trim()});
            for a in attrs {
                let (k, v) = a.trim().split_once('=').unwrap_or((a.trim(), ""));
                match k.to_ascii_lowercase().as_str() {
                    "path" => c["path"] = v.into(),
                    "domain" => c["domain"] = v.into(),
                    "expires" => c["expires"] = v.into(),
                    "httponly" => c["httpOnly"] = true.into(),
                    "secure" => c["secure"] = true.into(),
                    _ => {}
                }
            }
            c
        })
        .collect()
}

fn query_string(target: &str) -> Value {
    let Some((_, q)) = target.split_once('?') else { return Value::Array(Vec::new()) };
    let q = q.split('#').next().unwrap_or("");
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            let decode = |s: &str| String::from_utf8_lossy(&url_decode(s.as_bytes())).into_owned();
            json!({"name": decode(n), "value": decode(v)})
        })
        .collect()
}

// ---- 取り込み --------------------------------------------------------------

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// HAR のメッセージの Body（`encoding: base64` なら戻す）。
fn har_text(v: Option<&Value>) -> Vec<u8> {
    let Some(v) = v else { return Vec::new() };
    let text = str_of(v, "text");
    if str_of(v, "encoding").eq_ignore_ascii_case("base64") {
        base64_decode(text).unwrap_or_else(|| text.as_bytes().to_vec())
    } else {
        text.as_bytes().to_vec()
    }
}

/// HAR のヘッダの並び。HTTP/2 の疑似ヘッダ（`:authority` など）は除く。
fn har_headers(v: &Value) -> Vec<(String, String)> {
    v.get("headers")
        .and_then(Value::as_array)
        .map(|hs| {
            hs.iter()
                .map(|h| (str_of(h, "name").to_string(), str_of(h, "value").to_string()))
                .filter(|(n, _)| !n.is_empty() && !n.starts_with(':'))
                .collect()
        })
        .unwrap_or_default()
}

/// `http/2.0` や `h3` は HTTP/1.1 として記録する（このプロキシから送り直せるように）。
fn http1_version(v: &str) -> &'static str {
    if v.eq_ignore_ascii_case("HTTP/1.0") { "HTTP/1.0" } else { "HTTP/1.1" }
}

/// `https://host:port/path?q` を (scheme, host, port, target) に分ける。
fn split_url(url: &str) -> Option<(String, String, u16, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, target) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = if target.starts_with('?') { format!("/{target}") } else { target.to_string() };
    let target = target.split('#').next().unwrap_or("/").to_string();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, after) = h.split_once(']')?;
        let port = after.strip_prefix(':').map_or(Some(default_port), |p| p.parse().ok())?;
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (authority.to_string(), default_port),
        }
    };
    (!host.is_empty()).then_some((scheme, host.to_ascii_lowercase(), port, target))
}

fn us(v: Option<&Value>) -> Option<i64> {
    let ms = v?.as_f64()?;
    (ms >= 0.0).then(|| (ms * 1000.0).round() as i64)
}

fn timing_from(v: Option<&Value>) -> Option<Timing> {
    let v = v?;
    let ssl = us(v.get("ssl"));
    // HAR の connect は ssl を含む
    let connect = us(v.get("connect")).map(|c| (c - ssl.unwrap_or(0)).max(0));
    Some(Timing {
        blocked_us: us(v.get("blocked")).unwrap_or(0),
        dns_us: us(v.get("dns")),
        connect_us: connect,
        tls_us: ssl,
        send_us: us(v.get("send")).unwrap_or(0),
        wait_us: us(v.get("wait")).unwrap_or(0),
        receive_us: us(v.get("receive")).unwrap_or(0),
    })
}

/// HAR の 1 件を記録用のフローにする。URL が読めなければ None。メモ（comment）も返す。
fn flow_from_entry(e: &Value) -> Option<(NewFlow, Option<String>)> {
    let req = e.get("request")?;
    let (scheme, host, port, target) = split_url(str_of(req, "url"))?;
    let method = match str_of(req, "method") {
        "" => "GET".to_string(),
        m => m.to_string(),
    };
    let started_at_us = OffsetDateTime::parse(str_of(e, "startedDateTime"), &Rfc3339)
        .map(|t| (t.unix_timestamp_nanos() / 1000) as i64)
        .unwrap_or(0);
    let duration_us = us(e.get("time")).unwrap_or(0);

    // ---- リクエスト
    let mut req_headers = har_headers(req);
    if !req_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        req_headers.insert(0, ("Host".into(), authority(&scheme, &host, port)));
    }
    let mut req_head = format!("{method} {target} {}\r\n", http1_version(str_of(req, "httpVersion")));
    for (n, v) in &req_headers {
        req_head.push_str(&format!("{n}: {v}\r\n"));
    }
    req_head.push_str("\r\n");
    let req_body = har_text(req.get("postData"));

    // ---- レスポンス
    let res = e.get("response");
    let status = res.and_then(|r| r.get("status")).and_then(Value::as_u64).filter(|s| *s > 0).map(|s| s as u16);
    let (res_head, res_body) = match (res, status) {
        (Some(r), Some(code)) => {
            let body = har_text(r.get("content"));
            let mut res_headers = har_headers(r);
            // HAR の Body は展開済み。ヘッダのとおりに展開できなければ Content-Encoding を外す
            if let Some(i) = res_headers.iter().position(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
                && decode_content(&res_headers[i].1.to_ascii_lowercase(), &body).is_err()
            {
                res_headers.remove(i);
            }
            let mut head = format!("{} {code} {}\r\n", http1_version(str_of(r, "httpVersion")), str_of(r, "statusText"));
            for (n, v) in &res_headers {
                head.push_str(&format!("{n}: {v}\r\n"));
            }
            head.push_str("\r\n");
            (Some(head.into_bytes()), body)
        }
        _ => (None, Vec::new()),
    };
    let error = match e.get("_error").and_then(Value::as_str) {
        Some(err) if !err.is_empty() => Some(err.to_string()),
        _ if status.is_none() => Some("応答なし（HAR に記録されたレスポンスがありません）".into()),
        _ => None,
    };
    let note = e.get("comment").and_then(Value::as_str).filter(|c| !c.trim().is_empty()).map(str::to_string);
    let flow = NewFlow {
        source: FlowSource::Import,
        started_at_us,
        duration_us,
        scheme,
        host,
        port,
        method,
        target,
        status,
        req_head: req_head.into_bytes(),
        req_body,
        res_head,
        res_body,
        error,
        orig_request: None,
        orig_response: None,
        req_body_total: None,
        res_body_total: None,
        timing: timing_from(e.get("timings")),
    };
    Some((flow, note))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_queries_and_cookies() {
        assert_eq!(
            split_url("https://Example.com/a/b?x=1#frag"),
            Some(("https".into(), "example.com".into(), 443, "/a/b?x=1".into()))
        );
        assert_eq!(split_url("http://[::1]:8080"), Some(("http".into(), "::1".into(), 8080, "/".into())));
        assert_eq!(split_url("http://h?q"), Some(("http".into(), "h".into(), 80, "/?q".into())));
        assert_eq!(split_url("ws://h/"), None);
        assert_eq!(url_of("https", "::1", 8443, "/x"), "https://[::1]:8443/x");
        assert_eq!(url_of("http", "a", 80, "/"), "http://a/");
        assert_eq!(query_string("/p?a=1+2&b=%E3%81%82&c&bad=%zz"), json!([
            {"name": "a", "value": "1 2"},
            {"name": "b", "value": "あ"},
            {"name": "c", "value": ""},
            {"name": "bad", "value": "%zz"},
        ]));
        assert_eq!(
            response_cookies("HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/; HttpOnly\r\nSet-Cookie: flag; Secure\r\n\r\n"),
            json!([
                {"name": "a", "value": "1", "path": "/", "httpOnly": true},
                {"name": "flag", "value": "", "secure": true},
            ])
        );
    }

    #[test]
    fn entry_imports_back() {
        let e = json!({
            "startedDateTime": "2026-10-21T01:02:03.456Z",
            "time": 12.5,
            "comment": "memo",
            "request": {
                "method": "POST", "url": "https://api.example.com/v1/x?id=3", "httpVersion": "http/2.0",
                "headers": [{"name": ":authority", "value": "api.example.com"}, {"name": "content-type", "value": "application/json"}],
                "postData": {"mimeType": "application/json", "text": "{\"a\":1}"}
            },
            "response": {
                "status": 201, "statusText": "Created", "httpVersion": "http/2.0",
                "headers": [{"name": "content-encoding", "value": "gzip"}, {"name": "content-type", "value": "image/png"}],
                "content": {"size": 3, "mimeType": "image/png", "text": "AAEC", "encoding": "base64"}
            },
            "timings": {"blocked": 1, "dns": -1, "connect": 5, "ssl": 3, "send": 0.5, "wait": 4, "receive": 2}
        });
        let (f, note) = flow_from_entry(&e).unwrap();
        assert_eq!(note.as_deref(), Some("memo"));
        assert_eq!((f.scheme.as_str(), f.host.as_str(), f.port, f.target.as_str()), ("https", "api.example.com", 443, "/v1/x?id=3"));
        assert_eq!(f.started_at_us, 1_792_544_523_456_000);
        assert_eq!(f.duration_us, 12_500);
        assert_eq!(
            String::from_utf8(f.req_head).unwrap(),
            "POST /v1/x?id=3 HTTP/1.1\r\nHost: api.example.com\r\ncontent-type: application/json\r\n\r\n"
        );
        assert_eq!(f.req_body, b"{\"a\":1}");
        // 展開済みの Body なので Content-Encoding は外す
        assert_eq!(String::from_utf8(f.res_head.unwrap()).unwrap(), "HTTP/1.1 201 Created\r\ncontent-type: image/png\r\n\r\n");
        assert_eq!(f.res_body, [0, 1, 2]);
        assert_eq!(
            f.timing,
            Some(Timing { blocked_us: 1000, dns_us: None, connect_us: Some(2000), tls_us: Some(3000), send_us: 500, wait_us: 4000, receive_us: 2000 })
        );
        assert_eq!(f.source, FlowSource::Import);

        let failed = json!({"startedDateTime": "x", "request": {"url": "http://h/"}, "response": {"status": 0}, "_error": "net::ERR"});
        let (f, _) = flow_from_entry(&failed).unwrap();
        assert_eq!((f.status, f.res_head, f.error.as_deref()), (None, None, Some("net::ERR")));
        assert!(flow_from_entry(&json!({"request": {"url": "about:blank"}})).is_none());
    }

    #[test]
    fn timings_include_ssl_in_connect() {
        let t = Timing { blocked_us: 1000, dns_us: Some(2000), connect_us: Some(3000), tls_us: Some(4000), send_us: 0, wait_us: 5000, receive_us: 6000 };
        let v = timings(Some(&t), 21_000);
        assert_eq!((v["connect"].as_f64(), v["ssl"].as_f64(), v["wait"].as_f64()), (Some(7.0), Some(4.0), Some(5.0)));
        let reused = Timing { dns_us: None, connect_us: None, tls_us: None, ..t };
        assert_eq!(timings(Some(&reused), 0)["dns"].as_f64(), Some(-1.0));
        assert_eq!(timings(None, 3000)["wait"].as_f64(), Some(3.0));
        assert_eq!(timing_from(Some(&v)), Some(t));
    }
}
