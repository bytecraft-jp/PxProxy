//! 組み立て済みのリクエストのヘッダ・Cookie・パラメータの値だけを書き換える。他の部分と改行はそのまま残す。

use px_store::codec::{url_decode, url_encode};
use regex::{Captures, NoExpand, Regex};

fn is_header(line: &str, name: &str) -> bool {
    line.split_once(':').is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name))
}

/// 開始行と、残りの行に分ける。
fn split_start_line(head: &str) -> (&str, &str) {
    head.split_at(head.find('\n').map_or(head.len(), |i| i + 1))
}

/// 同名のヘッダをすべて除く。
pub(crate) fn remove_header(head: &mut String, name: &str) {
    let (start, rest) = split_start_line(head);
    *head = format!("{start}{}", rest.split_inclusive('\n').filter(|l| !is_header(l, name)).collect::<String>());
}

/// ヘッダの値を差し替える。無ければ最後に足す。
pub(crate) fn set_header(head: &mut String, name: &str, value: &str) {
    // 改行を含む値で、別のヘッダを作らない
    let value: String = value.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    let (start, rest) = split_start_line(head);
    let newline = if start.ends_with("\r\n") { "\r\n" } else { "\n" };
    let new_line = format!("{name}: {value}{newline}");
    let mut out = start.trim_end_matches(['\r', '\n']).to_string() + newline;
    let mut done = false;
    for line in rest.split_inclusive('\n') {
        let blank = line.trim_end_matches(['\r', '\n']).is_empty();
        let same = is_header(line, name);
        if (same || blank) && !done {
            out.push_str(&new_line);
            done = true;
        }
        if same {
            continue;
        }
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push_str(newline);
        }
    }
    if !done {
        out.push_str(&new_line);
    }
    *head = out;
}

/// Cookie ヘッダの `name` の値を差し替える。無ければ足す。`keep` が true を返した値は残す。
pub(crate) fn set_cookie(head: &mut String, name: &str, value: &str, keep: impl Fn(&str) -> bool) {
    let current = px_store::header_value(head, "cookie").unwrap_or_default().to_string();
    let mut found = false;
    let mut cookies: Vec<String> = Vec::new();
    for c in current.split(';').map(str::trim).filter(|c| !c.is_empty()) {
        match c.split_once('=') {
            Some((n, v)) if n.trim() == name => {
                found = true;
                cookies.push(if keep(v) { c.to_string() } else { format!("{name}={value}") });
            }
            _ => cookies.push(c.to_string()),
        }
    }
    if !found {
        cookies.push(format!("{name}={value}"));
    }
    let new = cookies.join("; ");
    if new != current {
        set_header(head, "Cookie", &new);
    }
}

/// `a=1&b=2` の形の `name` の値を差し替える。
fn replace_form(text: &str, name: &str, value: &str, keep: &impl Fn(&str) -> bool) -> String {
    text.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((n, v)) if url_decode(n.as_bytes()) == name.as_bytes() && !keep(v) => {
                format!("{n}={}", url_encode(value.as_bytes(), false))
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Query・Cookie・ヘッダ・Body（form / JSON の文字列 / multipart）にある `name` の値を差し替える。無ければ何もしない。
/// Body を変えたら true を返す。
pub(crate) fn replace_parameter(head: &mut String, body: &mut Vec<u8>, name: &str, value: &str, keep: impl Fn(&str) -> bool) -> bool {
    let (start, rest) = split_start_line(head);
    let mut words = start.splitn(3, ' ');
    if let (Some(method), Some(target), Some(version)) = (words.next(), words.next(), words.next())
        && let Some((path, query)) = target.split_once('?')
    {
        *head = format!("{method} {path}?{} {version}{rest}", replace_form(query, name, value, &keep));
    }
    let in_cookie = px_store::header_value(head, "cookie")
        .is_some_and(|c| c.split(';').any(|c| c.split_once('=').is_some_and(|(n, _)| n.trim() == name)));
    if in_cookie {
        set_cookie(head, name, value, &keep);
    }
    if px_store::header_value(head, name).is_some_and(|v| !keep(v)) {
        set_header(head, name, value);
    }
    let content_type = px_store::header_value(head, "content-type").unwrap_or_default().to_ascii_lowercase();
    let Ok(text) = std::str::from_utf8(body) else { return false };
    let new = if content_type.contains("x-www-form-urlencoded") {
        replace_form(text, name, value, &keep)
    } else if content_type.contains("json") {
        let key = regex::escape(&serde_json::to_string(name).unwrap_or_default());
        let Ok(re) = Regex::new(&format!(r#"({key}\s*:\s*)"((?:[^"\\]|\\.)*)""#)) else { return false };
        let json = serde_json::to_string(value).unwrap_or_default();
        re.replace_all(text, |c: &Captures<'_>| if keep(&c[2]) { c[0].to_string() } else { format!("{}{json}", &c[1]) }).into_owned()
    } else if content_type.starts_with("multipart/form-data") {
        let pattern = format!(r#"(?i)(;\s*name="{}"\r?\n(?:[^\r\n]+\r?\n)*\r?\n)([^\r\n]*)"#, regex::escape(name));
        let Ok(re) = Regex::new(&pattern) else { return false };
        match re.captures(text) {
            Some(c) if !keep(&c[2]) => re.replace(text, NoExpand(&format!("{}{value}", &c[1]))).into_owned(),
            _ => return false,
        }
    } else {
        return false;
    };
    let changed = new.as_bytes() != body.as_slice();
    if changed {
        *body = new.into_bytes();
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_cookies_keep_the_rest_of_the_head() {
        let mut head = "GET / HTTP/1.1\r\nHost: a\r\nX-Key: 1\r\nCookie: sid=old; t=1\r\n\r\n".to_string();
        set_header(&mut head, "x-key", "2\r\nEvil: 1");
        set_header(&mut head, "New", "n");
        set_cookie(&mut head, "sid", "fresh", |_| false);
        set_cookie(&mut head, "t", "2", |v| v == "1");
        set_cookie(&mut head, "added", "3", |_| false);
        assert_eq!(head, "GET / HTTP/1.1\r\nHost: a\r\nx-key: 2Evil: 1\r\nCookie: sid=fresh; t=1; added=3\r\nNew: n\r\n\r\n");
        remove_header(&mut head, "COOKIE");
        assert!(!head.contains("Cookie") && head.ends_with("\r\n\r\n"));
        let mut head = "GET / HTTP/1.1\nHost: a".to_string();
        set_header(&mut head, "A", "b");
        assert_eq!(head, "GET / HTTP/1.1\nHost: a\nA: b\n");
    }

    fn replaced(content_type: &str, body: &str) -> String {
        let mut head = format!("POST /?a=1 HTTP/1.1\nContent-Type: {content_type}\n\n");
        let mut body = body.as_bytes().to_vec();
        replace_parameter(&mut head, &mut body, "csrf", "N+/$1\"", |v| v == "keep");
        String::from_utf8(body).unwrap()
    }

    #[test]
    fn parameters_are_replaced_in_every_place() {
        let mut head = "POST /x?csrf=old&a=csrf HTTP/1.1\nHost: a\nCSRF: old\nCookie: csrf=old; b=1\n\n".to_string();
        assert!(!replace_parameter(&mut head, &mut Vec::new(), "csrf", "n/w", |_| false));
        assert_eq!(head, "POST /x?csrf=n%2Fw&a=csrf HTTP/1.1\nHost: a\ncsrf: n/w\nCookie: csrf=n/w; b=1\n\n");

        assert_eq!(replaced("application/x-www-form-urlencoded", "a=1&csrf=old"), "a=1&csrf=N%2B%2F%241%22");
        assert_eq!(replaced("application/x-www-form-urlencoded", "csrf=keep"), "csrf=keep", "残すと決めた値は上書きしない");
        assert_eq!(replaced("application/json", r#"{"csrf" : "o\"ld","x":"csrf"}"#), r#"{"csrf" : "N+/$1\"","x":"csrf"}"#);
        let part = |v: &str| format!("--b\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{v}\r\n--b--\r\n");
        assert_eq!(replaced("multipart/form-data; boundary=b", &part("old")), part("N+/$1\""));
        assert_eq!(replaced("text/plain", "csrf=old"), "csrf=old");
    }
}
