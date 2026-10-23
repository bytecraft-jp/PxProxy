//! リクエストのチェック（URL 内の機密らしきパラメータ・平文 HTTP での資格情報の送信・シリアライズされたオブジェクト）

use super::{BASIC_AUTH_HTTP, Ctx, Exchange, Found, PASSWORD_OVER_HTTP, SENSITIVE_QUERY};
use crate::codec::url_decode;
use crate::decode::{header, headers};

/// リクエストの Body を調べる上限
const MAX_REQ_BODY: usize = 64 * 1024;

/// クエリ・フォームのパラメータ名で機密らしいもの
const SENSITIVE_PARAMS: &[&str] = &[
    "password", "passwd", "pwd", "pass", "passphrase", "secret", "client_secret", "token", "access_token",
    "refresh_token", "id_token", "api_key", "apikey", "auth", "session", "sessionid", "sid", "jsessionid",
    "phpsessid",
];

pub(super) fn scan(c: &Ctx<'_>, found: &mut Found) {
    let x = c.x;
    found.jwts(&c.req, "リクエスト");
    let body = (!x.req_body.is_empty()).then(|| String::from_utf8_lossy(&x.req_body[..x.req_body.len().min(MAX_REQ_BODY)]));
    if let Some(body) = &body {
        found.jwts(body, "リクエストの Body");
    }
    if let Some(query) = query_of(x.target) {
        for name in param_names(query) {
            if is_sensitive_param(&name) {
                found.add(SENSITIVE_QUERY, name);
            }
        }
    }
    for (name, value) in &c.params {
        found.serialized(&format!("パラメータ {name}"), value.as_bytes());
    }
    for cookie in headers(&c.req, "cookie").flat_map(|v| v.split(';')) {
        if let Some((name, value)) = cookie.split_once('=') {
            found.serialized(&format!("Cookie {}", name.trim()), &url_decode(value.trim().as_bytes()));
        }
    }
    if !x.req_body.is_empty() && !is_form(&c.req) {
        found.serialized("リクエストの Body", &x.req_body[..x.req_body.len().min(MAX_REQ_BODY)]);
    }
    if c.https {
        return;
    }
    if header(&c.req, "authorization").is_some_and(|v| v.len() > 6 && v[..6].eq_ignore_ascii_case("basic ")) {
        found.add(BASIC_AUTH_HTTP, "Authorization: Basic");
    }
    if is_form(&c.req)
        && let Some(body) = &body
        && let Some(name) = param_names(body).find(|n| matches!(n.to_ascii_lowercase().as_str(), "password" | "passwd" | "pwd" | "pass"))
    {
        found.add(PASSWORD_OVER_HTTP, format!("{} {} のパラメータ {name}", x.method, c.path));
    }
}

/// クエリとフォーム（x-www-form-urlencoded）のパラメータ (名前, 値)。URL デコードする。
pub(super) fn params(x: &Exchange<'_>, req: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut add = |s: &str| {
        for kv in s.split('&').filter(|kv| !kv.is_empty()) {
            let (n, v) = kv.split_once('=').unwrap_or((kv, ""));
            let decode = |s: &str| String::from_utf8_lossy(&url_decode(s.as_bytes())).into_owned();
            out.push((decode(n), decode(v)));
        }
    };
    if let Some(query) = query_of(x.target) {
        add(query);
    }
    if is_form(req) && !x.req_body.is_empty() {
        add(&String::from_utf8_lossy(&x.req_body[..x.req_body.len().min(MAX_REQ_BODY)]));
    }
    out
}

fn query_of(target: &str) -> Option<&str> {
    target.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(""))
}

fn is_form(req: &str) -> bool {
    header(req, "content-type").is_some_and(|v| v.to_ascii_lowercase().contains("x-www-form-urlencoded"))
}

fn is_sensitive_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SENSITIVE_PARAMS.contains(&n.as_str())
}

/// `a=1&b&c=3` のパラメータ名（URL デコードしない）。
fn param_names(query: &str) -> impl Iterator<Item = String> + '_ {
    query.split('&').filter_map(|kv| {
        let name = kv.split('=').next().unwrap_or("").trim();
        (!name.is_empty()).then(|| name.to_string())
    })
}
