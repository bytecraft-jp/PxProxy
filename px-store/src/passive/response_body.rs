//! レスポンスの本文のチェック（エラーメッセージ・ディレクトリ一覧・ソースマップ・HTML コメント・混在コンテンツ・
//! 内部 IP・内部ホスト名・GraphQL など）

use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    Ctx, DIRECTORY_LISTING, ERROR_MESSAGE, Found, GRAPHQL_INTROSPECTION, HTML_COMMENT, INTERNAL_HOST, JSON_AS_HTML,
    MIXED_CONTENT, PASSWORD_OVER_HTTP, PRIVATE_IP, Response, SOURCE_MAP, SQL_ERROR,
};
use crate::content_encoding::decode_content;
use crate::text::floor_char_boundary;

/// 本文を調べる上限（展開後）
const MAX_SCAN_BODY: usize = 2 * 1024 * 1024;

/// 内部ネットワークで使うトップレベルドメイン
const INTERNAL_TLDS: &[&str] = &["internal", "intranet", "intra", "corp", "lan", "local", "localdomain"];

/// 内部ホスト名の候補。1 番目のキャプチャは前の `//` か `@`（URL・メールの一部なら 1 階層でも内部ホスト名とみなす）
static INTERNAL_HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)(//|@)?\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{}))\b", INTERNAL_TLDS.join("|")))
        .expect("valid regex")
});

static SQL_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(you have an error in your sql syntax|warning: mysqli?_|mysql_fetch_|valid mysql result",
        r"|unclosed quotation mark after the character string|microsoft ole db provider for (?:sql server|odbc)",
        r"|\[odbc [^\]]*driver|odbc (?:sql server )?driver|sqlstate\[\w+\]|pg_query\(\)|psql: error|postgresql query failed",
        r"|syntax error at or near|ora-\d{5}|quoted string not properly terminated|sqlite3?::|sqlite_error",
        r"|near \x22[^\x22]{1,40}\x22: syntax error|db2 sql error|sybase message|jdbc\.\w+exception|org\.hibernate\.\w+exception)"
    ))
    .expect("valid regex")
});

static ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(Traceback \(most recent call last\)|Exception in thread \x22|\bat (?:java|javax|org\.springframework|org\.apache)\.[\w$.]+\([\w$]+\.java:\d+\)",
        r"|(?:PHP )?(?:Fatal error|Parse error|Warning|Notice): .{1,200}? in .{1,200}? on line \d+",
        r"|System\.\w+Exception: |   at System\.[\w.`]+\(|Server Error in '[^']*' Application",
        r"|\bat [\w$.]+ \((?:/|[A-Za-z]:\\)[^)]+\.js:\d+:\d+\)|Whoops, looks like something went wrong",
        r"|ActionController::\w+|\(most recent call last\)|java\.lang\.\w+(?:Exception|Error)",
        r"|Microsoft \.NET Framework Version:|<b>Warning</b>:  .{1,200}? in <b>)"
    ))
    .expect("valid regex")
});

static PRIVATE_IP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").expect("valid regex")
});

static LISTING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(<title>\s*Index of /|<h1>\s*Index of /|<title>\s*Directory Listing For|\[To Parent Directory\])")
        .expect("valid regex")
});

static PASSWORD_INPUT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<input[^>]+type\s*=\s*["']?password"#).expect("valid regex"));

static SOURCE_MAP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)").expect("valid regex"));

static HTML_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<!--(.*?)-->").expect("valid regex"));

/// HTML コメントで気にする語
static COMMENT_KEYWORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(password|passwd|secret|token|api[_-]?key|credential|todo|fixme|hack|debug|internal",
        r"|パスワード|秘密|暫定|仮実装|要修正|デバッグ|本番|検証用|テスト用)"
    ))
    .expect("valid regex")
});

static MIXED_CONTENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<(?:script|iframe|frame|link|form|object|embed)\b[^>]*?\b(?:src|href|action|data)\s*=\s*["']?(http://[^"'\s>]+)"#)
        .expect("valid regex")
});

pub(super) fn scan(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    let exchange = ctx.exchange;
    let path = ctx.path;
    // テキストだけ。ソースマップ本体や .env などは application/octet-stream で返ることもある
    let source_map_file = res.is_ok && path.ends_with(".map");
    let plain_file = res.is_ok && super::exposure::is_plain_file(path);
    if exchange.res_body.is_empty() || !(is_text_type(&res.content_type) || source_map_file || plain_file) {
        return;
    }
    let encoding = res.header("content-encoding").unwrap_or_default().to_ascii_lowercase();
    let decoded = match decode_content(&encoding, exchange.res_body) {
        Ok(Some(d)) => Cow::Owned(d),
        Ok(None) => Cow::Borrowed(exchange.res_body),
        Err(_) => return,
    };
    let body = String::from_utf8_lossy(&decoded[..decoded.len().min(MAX_SCAN_BODY)]);
    let (html, ct) = (res.is_html, res.content_type.as_str());

    if let Some(m) = SQL_ERROR_RE.find(&body) {
        found.add(SQL_ERROR, snippet(&body, m.start(), m.end()));
    }
    if let Some(m) = ERROR_RE.find(&body) {
        found.add(ERROR_MESSAGE, snippet(&body, m.start(), m.end()));
    }
    if html && LISTING_RE.is_match(&body) {
        found.add(DIRECTORY_LISTING, path);
    }
    if html && !ctx.https && PASSWORD_INPUT_RE.is_match(&body) {
        found.add(PASSWORD_OVER_HTTP, format!("{path} のパスワード入力欄"));
    }
    found.check_jwts(&body, "レスポンスの Body");
    super::exposure::scan(ctx, res, &body, found);
    if source_map_file && body.contains("\"mappings\"") && body.contains("\"sources\"") {
        found.add(SOURCE_MAP, format!("{path}（ソースマップ本体）"));
    } else if ct.contains("javascript") || ct == "text/css" || path.ends_with(".js") || path.ends_with(".css") {
        // ソースマップの参照は末尾にあるので後ろから探す
        let tail = &body[floor_char_boundary(&body, body.len().saturating_sub(64 * 1024))..];
        if let Some(m) = SOURCE_MAP_RE.captures_iter(tail).last() {
            let url = &m[1];
            found.add(SOURCE_MAP, if url.starts_with("data:") { "埋め込み（data: URI）" } else { url });
        }
    }
    if html && res.is_ok && is_json(&body) {
        found.add(JSON_AS_HTML, path);
    }
    if ct.contains("json") && body.contains("\"__schema\"") && body.contains("\"queryType\"") {
        found.add(GRAPHQL_INTROSPECTION, path);
    }
    // JavaScript はプロパティの参照（e.target.local など）と見分けにくいので見ない
    if !(ct.contains("javascript") || path.ends_with(".js")) {
        check_internal_hosts(ctx, &body, found);
    }
    if html {
        super::reflection::scan(ctx, &body, found);
        found.detect_techs_in_html(&body);
        check_html_comments(&body, found);
        if ctx.https {
            check_mixed_content(&body, found);
        }
    }
    // 接続先自体が内部アドレスなら、本文に内部アドレスが出るのは当たり前なので見ない
    if !exchange.host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private()) {
        check_private_ips(&body, found);
    }
}

/// 気になる語を含む HTML コメント（3 件まで）
fn check_html_comments(body: &str, found: &mut Found) {
    let mut n = 0;
    for m in HTML_COMMENT_RE.captures_iter(body).take(500) {
        let comment = m[1].trim();
        // 条件付きコメント（<!--[if IE]>）は対象外
        if comment.starts_with("[if") || comment.starts_with("<![endif") || !COMMENT_KEYWORD_RE.is_match(comment) {
            continue;
        }
        found.add(HTML_COMMENT, comment.split_whitespace().collect::<Vec<_>>().join(" "));
        n += 1;
        if n >= 3 {
            break;
        }
    }
}

/// HTTPS のページから HTTP で読み込んでいる URL（3 件まで）
fn check_mixed_content(body: &str, found: &mut Found) {
    let mut n = 0;
    for m in MIXED_CONTENT_RE.captures_iter(body) {
        let tag = m[0].to_ascii_lowercase();
        // link は読み込むもの（stylesheet など）だけ。canonical / alternate などはただのリンク
        if tag.starts_with("<link") && !["stylesheet", "preload", "import", "modulepreload"].iter().any(|r| tag.contains(r)) {
            continue;
        }
        found.add(MIXED_CONTENT, &m[1]);
        n += 1;
        if n >= 3 {
            break;
        }
    }
}

/// プライベート IP アドレス（5 件まで）
fn check_private_ips(body: &str, found: &mut Found) {
    let mut n = 0;
    for m in PRIVATE_IP_RE.find_iter(body) {
        // 前後が数字・ドットならバージョン番号などの一部
        let before = body[..m.start()].chars().next_back();
        let after = body[m.end()..].chars().next();
        if before.is_some_and(|c| c == '.' || c.is_ascii_digit()) || after.is_some_and(|c| c == '.' && body[m.end() + 1..].starts_with(|d: char| d.is_ascii_digit())) {
            continue;
        }
        if m.as_str().parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private()) {
            found.add(PRIVATE_IP, m.as_str());
            n += 1;
            if n >= 5 {
                break;
            }
        }
    }
}

/// 内部ネットワークのホスト名（5 件まで）。接続先自体が内部ホストなら見ない。
pub(super) fn check_internal_hosts(ctx: &Ctx<'_>, text: &str, found: &mut Found) {
    let own = ctx.exchange.host.rsplit('.').next().unwrap_or("");
    if INTERNAL_TLDS.iter().any(|t| own.eq_ignore_ascii_case(t)) {
        return;
    }
    let mut n = 0;
    for m in INTERNAL_HOST_RE.captures_iter(text) {
        let name = m.get(2).expect("group 2");
        // 1 階層（this.local など）は、URL・メールの一部のときだけ
        if m.get(1).is_none() && name.as_str().matches('.').count() < 2 {
            continue;
        }
        // 続きがあるなら別のドメインの一部（api.corp.example.com）か、関数の呼び出し
        let rest = &text[name.end()..];
        if rest.starts_with('(') || (rest.starts_with('.') && rest[1..].starts_with(|ch: char| ch.is_ascii_alphanumeric())) {
            continue;
        }
        found.add(INTERNAL_HOST, name.as_str().to_ascii_lowercase());
        n += 1;
        if n >= 5 {
            break;
        }
    }
}

/// 本文全体が JSON のオブジェクト・配列か
fn is_json(body: &str) -> bool {
    let t = body.trim_start();
    (t.starts_with('{') || t.starts_with('[')) && serde_json::from_str::<serde::de::IgnoredAny>(body).is_ok()
}

fn is_text_type(ct: &str) -> bool {
    ct.is_empty()
        || ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("x-www-form-urlencoded")
}

/// 一致箇所の前後を少し含めた 1 行の抜粋。
fn snippet(body: &str, start: usize, end: usize) -> String {
    let mut s = start.saturating_sub(20);
    while !body.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = (end + 40).min(body.len());
    while !body.is_char_boundary(e) {
        e += 1;
    }
    body[s..e].split_whitespace().collect::<Vec<_>>().join(" ")
}
