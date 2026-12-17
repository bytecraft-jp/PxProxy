//! 画面遷移の復元に使う HTML のフォーム・リンク解析と URL 解決。

use super::{Button, Form, Page};
use crate::text_codec::{html_decode, url_decode};
use crate::markup::{self, MarkupToken};

/// ボタンの name=value を探すリクエスト Body の上限
const MAX_PARAMS: usize = 64 * 1024;

pub(super) fn strip_fragment(url: &str) -> &str {
    url.split('#').next().unwrap_or("")
}

pub(super) fn strip_query(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or("")
}

/// URL のクエリと、リクエストの Body（application/x-www-form-urlencoded とみなす）の name=value。
pub(super) fn form_params(url: &str, body: &[u8]) -> Vec<(String, String)> {
    let decode = |s: &str| String::from_utf8_lossy(&url_decode(s.as_bytes())).into_owned();
    let query = strip_fragment(url).split_once('?').map_or("", |(_, q)| q);
    let body = String::from_utf8_lossy(&body[..body.len().min(MAX_PARAMS)]);
    query
        .split('&')
        .chain(body.split('&'))
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (!k.is_empty()).then(|| (decode(k), decode(v)))
        })
        .collect()
}

/// `https://host:port` と、その後ろ（パス以降。無ければ `/`）。
fn split_origin(url: &str) -> Option<(&str, &str)> {
    let start = url.find("://")? + 3;
    match url[start..].find(['/', '?']) {
        Some(p) => Some((&url[..start + p], &url[start + p..])),
        None => Some((url, "/")),
    }
}

/// `base` の画面から見た `href` の URL（フラグメントを除く）。http(s) 以外は None。
pub(in crate::app) fn resolve(base: &str, href: &str) -> Option<String> {
    let href = strip_fragment(href.trim());
    let (origin, base_rest) = split_origin(strip_fragment(base))?;
    if let Some(rest) = href.strip_prefix("//") {
        let scheme = &origin[..origin.find(':')?];
        return Some(format!("{scheme}://{rest}"));
    }
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(href.to_string());
    }
    // javascript: / mailto: など
    if href.find(':').is_some_and(|c| href.find(['/', '?']).is_none_or(|s| c < s)) {
        return None;
    }
    let base_path = strip_query(base_rest);
    let joined = match href {
        "" => base_rest.to_string(),
        h if h.starts_with('?') => format!("{base_path}{h}"),
        h if h.starts_with('/') => h.to_string(),
        h => format!("{}{h}", &base_path[..base_path.rfind('/').map_or(0, |p| p + 1)]),
    };
    Some(format!("{origin}{}", remove_dot_segments(&joined)))
}

/// パスの `.` と `..` を畳む（クエリはそのまま）。
fn remove_dot_segments(path_query: &str) -> String {
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_query, None),
    };
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    for seg in &segments {
        match *seg {
            "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    // 末尾が `.` / `..` ならディレクトリを指す
    if segments.last().is_some_and(|s| matches!(*s, "." | "..")) {
        out.push("");
    }
    let mut s = format!("/{}", out.join("/"));
    if let Some(q) = query {
        s.push('?');
        s.push_str(q);
    }
    s
}

/// タグ `<x a="1" b=2 c>` の属性の値（HTML エンティティを戻したもの）。
fn attr(raw: &str, name: &str) -> Option<String> {
    let b = raw.as_bytes();
    // タグ名を飛ばす
    let mut i = raw.find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')?;
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            return None;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let key = &raw[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if b.get(i) == Some(&b'=') {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
                let s = i + 1;
                let e = raw[s..].find(q as char).map_or(raw.len(), |p| s + p);
                value = &raw[s..e];
                i = (e + 1).min(raw.len());
            } else {
                let s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = &raw[s..i];
            }
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(html_decode(value));
        }
    }
}

/// 要素の中の文字（エンティティを戻し、空白をまとめたもの）。
fn clean_text(s: &str) -> String {
    html_decode(s).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// HTML から画面名（`<title>`、なければ `<h1>`）とフォーム・リンクを取り出す。`url` はこの画面の URL。
pub(super) fn parse_page(html: &str, url: &str) -> (Option<String>, Page) {
    let mut title = None;
    let mut h1 = None;
    let mut page = Page::default();
    let mut form: Option<Form> = None;
    // 中の文字を集めている要素: (要素名, 開始タグ, 集めた文字)
    let mut capture: Option<(&str, &str, String)> = None;
    for token in markup::tokenize_markup(html, true) {
        match token {
            MarkupToken::Text(t) => {
                if let Some((_, _, text)) = &mut capture {
                    text.push_str(t);
                }
            }
            MarkupToken::Open { name, raw, empty } => {
                if name.eq_ignore_ascii_case("form") {
                    let method = attr(raw, "method").map(|m| m.trim().to_ascii_uppercase()).filter(|m| !m.is_empty());
                    let action = attr(raw, "action").unwrap_or_default();
                    form = resolve(url, &action).map(|a| {
                        let action = strip_query(&a).to_string();
                        let path = split_origin(&action).map_or("/", |(_, p)| p).to_string();
                        Form {
                            method: method.unwrap_or_else(|| "GET".into()),
                            action,
                            path,
                            buttons: Vec::new(),
                            used: false,
                        }
                    });
                } else if name.eq_ignore_ascii_case("input") {
                    let kind = attr(raw, "type").unwrap_or_default().to_ascii_lowercase();
                    if let Some(f) = &mut form
                        && matches!(kind.as_str(), "submit" | "image")
                    {
                        let value = attr(raw, "value").unwrap_or_default();
                        let label = [value.clone(), attr(raw, "alt").unwrap_or_default()]
                            .into_iter()
                            .map(|s| clean_text(&s))
                            .find(|s| !s.is_empty())
                            .unwrap_or_else(|| "送信".into());
                        f.buttons.push(Button { name: attr(raw, "name"), value, label });
                    }
                } else if !empty
                    && capture.is_none()
                    && ["a", "button", "title", "h1"].iter().any(|n| n.eq_ignore_ascii_case(name))
                {
                    capture = Some((name, raw, String::new()));
                }
            }
            MarkupToken::Close { name, .. } => {
                if name.eq_ignore_ascii_case("form") {
                    page.forms.extend(form.take());
                    continue;
                }
                let Some((open, raw, text)) = capture.take_if(|(n, _, _)| n.eq_ignore_ascii_case(name)) else {
                    continue;
                };
                let text = clean_text(&text);
                match open.to_ascii_lowercase().as_str() {
                    "title" if !text.is_empty() => title = title.or(Some(text)),
                    "h1" if !text.is_empty() => h1 = h1.or(Some(text)),
                    "a" => {
                        let text =
                            Some(text).filter(|t| !t.is_empty()).or_else(|| attr(raw, "title").map(|t| clean_text(&t)));
                        if let Some(text) = text.filter(|t| !t.is_empty())
                            && let Some(href) = attr(raw, "href")
                            && let Some(target) = resolve(url, &href)
                        {
                            page.links.entry(target).or_insert(text);
                        }
                    }
                    "button" => {
                        let kind = attr(raw, "type").unwrap_or_default().to_ascii_lowercase();
                        if let Some(f) = &mut form
                            && !matches!(kind.as_str(), "button" | "reset")
                        {
                            let value = attr(raw, "value").unwrap_or_default();
                            let label = if text.is_empty() { clean_text(&value) } else { text };
                            let label = if label.is_empty() { "送信".into() } else { label };
                            f.buttons.push(Button { name: attr(raw, "name"), value, label });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    // 閉じていないフォーム
    page.forms.extend(form);
    (title.or(h1), page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_urls() {
        let base = "https://example.com/entry/new?x=1#top";
        assert_eq!(resolve(base, "confirm").as_deref(), Some("https://example.com/entry/confirm"));
        assert_eq!(resolve(base, "../a/./b#f").as_deref(), Some("https://example.com/a/b"));
        assert_eq!(resolve(base, "/top?q=1").as_deref(), Some("https://example.com/top?q=1"));
        assert_eq!(resolve(base, "?y=2").as_deref(), Some("https://example.com/entry/new?y=2"));
        assert_eq!(resolve(base, "").as_deref(), Some("https://example.com/entry/new?x=1"));
        assert_eq!(resolve(base, "//cdn.example.com/a").as_deref(), Some("https://cdn.example.com/a"));
        assert_eq!(resolve(base, "javascript:void(0)"), None);
        assert_eq!(resolve(base, "mailto:a@example.com"), None);
        assert_eq!(resolve("https://example.com", "a").as_deref(), Some("https://example.com/a"));
    }

    #[test]
    fn reads_attributes() {
        let raw = r#"<input type=submit name="go" value='確認 &amp; 送信' disabled>"#;
        assert_eq!(attr(raw, "TYPE").as_deref(), Some("submit"));
        assert_eq!(attr(raw, "value").as_deref(), Some("確認 & 送信"));
        assert_eq!(attr(raw, "disabled").as_deref(), Some(""));
        assert_eq!(attr(raw, "id"), None);
        assert_eq!(attr("<a href=/x/y>", "href").as_deref(), Some("/x/y"));
    }

    #[test]
    fn parses_forms_and_links() {
        let html = r##"<html><head><title> 確認画面 </title></head><body><h1>確認</h1>
            <form action="back" method="post"><button>戻る</button></form>
            <form action="register" method="POST"><input type="hidden" name="t" value="1">
              <button type="button">印刷</button><button name="act" value="ok"><span>登録</span>する</button>
              <input type="submit" name="act" value="下書き"></form>
            <a href="/help#faq">ヘルプ</a><a href="#top">上へ</a><a href="/img"><img src=x></a></body></html>"##;
        let (title, page) = parse_page(html, "https://example.com/entry/confirm");
        assert_eq!(title.as_deref(), Some("確認画面"));
        assert_eq!(page.forms.len(), 2);
        assert_eq!(
            (page.forms[0].method.as_str(), page.forms[0].action.as_str()),
            ("POST", "https://example.com/entry/back")
        );
        assert_eq!(page.forms[0].labels().as_deref(), Some("戻る"));
        let register = &page.forms[1];
        assert_eq!(register.path, "/entry/register");
        assert_eq!(register.labels().as_deref(), Some("登録する / 下書き"), "type=button は送信ボタンではない");
        let sent = |body: &str| register.label_for(&form_params("https://example.com/entry/register", body.as_bytes()));
        assert_eq!(sent("t=1&act=ok").as_deref(), Some("登録する"));
        assert_eq!(sent("t=1&act=%E4%B8%8B%E6%9B%B8%E3%81%8D").as_deref(), Some("下書き"));
        assert_eq!(sent("t=1").as_deref(), Some("登録する / 下書き"), "どれか分からなければ全部");
        assert_eq!(page.links.get("https://example.com/help").map(String::as_str), Some("ヘルプ"));
        assert_eq!(page.links.len(), 2, "文字のないリンクは除く: {:?}", page.links);
    }
}
