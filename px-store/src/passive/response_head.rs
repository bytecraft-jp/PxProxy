//! レスポンスヘッダのチェック（セキュリティヘッダ・Cookie の属性・CORS・キャッシュ・バージョンの開示・許可するメソッドなど）

use super::{
    CACHEABLE_SENSITIVE, CLICKJACKING, COOKIE_BROAD_DOMAIN, COOKIE_NO_HTTPONLY, COOKIE_NO_SAMESITE, COOKIE_NO_SECURE,
    COOKIE_SAMESITE_NONE_INSECURE, CORS_REFLECT, CORS_WILDCARD, CSP_MISSING, Ctx, DANGEROUS_METHODS, DEBUG_MODE, Found,
    HSTS_MISSING, NOSNIFF_MISSING, OPEN_REDIRECT, Response, SERVER_VERSION, SOURCE_MAP,
};
use crate::codec::url_decode;
use crate::headers::{header_value, header_values};

/// OIDC / OAuth の戻り先。登録済みの URL と照合されるので、オープンリダイレクトの候補にしない
const OAUTH_REDIRECT_PARAMS: &[&str] = &["redirect_uri", "post_logout_redirect_uri"];

/// Allow ヘッダにあると気にするメソッド
const DANGEROUS_METHOD_NAMES: &[&str] =
    &["PUT", "DELETE", "TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"];

pub(super) fn scan(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    found.check_jwts(&res.head, "レスポンスヘッダ");
    for name in ["sourcemap", "x-sourcemap"] {
        if let Some(v) = res.header(name) {
            found.add(SOURCE_MAP, format!("{name}: {v}"));
        }
    }
    check_cache(ctx, res, found);
    for (name, value) in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]
        .iter()
        .flat_map(|n| header_values(&res.head, n).map(move |v| (*n, v)))
    {
        if value.bytes().any(|b| b.is_ascii_digit()) {
            found.add(SERVER_VERSION, format!("{name}: {value}"));
        }
    }
    found.detect_techs_in_head(ctx, res);
    // Set-Cookie の Domain は Cookie の設定として見るので除く
    let head: String = res.head.lines().filter(|l| !l.to_ascii_lowercase().starts_with("set-cookie:")).collect::<Vec<_>>().join("\n");
    super::response_body::check_internal_hosts(ctx, &head, found);
    check_cookies(ctx, res, found);
    check_cors(ctx, res, found);
    let methods: Vec<String> = header_values(&res.head, "allow")
        .flat_map(|v| v.split(','))
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| DANGEROUS_METHOD_NAMES.contains(&m.as_str()))
        .collect();
    if !methods.is_empty() {
        found.add(DANGEROUS_METHODS, format!("Allow: {}", methods.join(", ")));
    }
    check_open_redirect(ctx, res, found);
    for name in ["x-debug-token-link", "x-debug-token"] {
        if res.header(name).is_some() {
            found.add(DEBUG_MODE, format!("{}（Symfony のプロファイラ: {name}）", ctx.path));
            break;
        }
    }
    // PHP DebugBar（Laravel Debugbar など）は Ajax の応答にもヘッダ・Cookie を付ける
    if res.header("phpdebugbar-id").is_some() {
        found.add(DEBUG_MODE, format!("{}（PHP DebugBar: phpdebugbar-id）", ctx.path));
    } else if let Some(name) = header_values(&res.head, "set-cookie")
        .filter_map(|v| v.split_once('=').map(|(n, _)| n.trim()))
        .find(|n| n.starts_with("PHPDEBUGBAR_"))
    {
        found.add(DEBUG_MODE, format!("{}（PHP DebugBar: Set-Cookie {name}）", ctx.path));
    }
    if res.is_html && res.is_ok {
        let csp = header_values(&res.head, "content-security-policy").collect::<Vec<_>>().join(";").to_ascii_lowercase();
        if ctx.https && res.header("strict-transport-security").is_none() {
            found.add(HSTS_MISSING, ctx.path);
        }
        if csp.is_empty() {
            found.add(CSP_MISSING, ctx.path);
        }
        if res.header("x-frame-options").is_none() && !csp.contains("frame-ancestors") {
            found.add(CLICKJACKING, ctx.path);
        }
    }
    if res.is_ok && !ctx.exchange.res_body.is_empty() && !res.header("x-content-type-options").is_some_and(|v| v.eq_ignore_ascii_case("nosniff")) {
        found.add(NOSNIFF_MISSING, if res.content_type.is_empty() { "Content-Type なし" } else { &res.content_type });
    }
}

/// 機密らしい応答（Set-Cookie あり・Authorization 付きのリクエスト）のキャッシュを禁止しているか
fn check_cache(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    let ct = &res.content_type;
    if !(200..300).contains(&res.status) || !(res.is_html || ct.contains("json") || ct.contains("xml") || ct == "text/plain") {
        return;
    }
    let cache_control = header_values(&res.head, "cache-control").collect::<Vec<_>>().join(",").to_ascii_lowercase();
    let forbidden = ["no-store", "private", "no-cache"].iter().any(|d| cache_control.contains(d))
        || res.header("pragma").is_some_and(|v| v.to_ascii_lowercase().contains("no-cache"));
    let reason = if header_values(&res.head, "set-cookie").next().is_some() {
        Some("Set-Cookie あり")
    } else if header_value(&ctx.req_head, "authorization").is_some() {
        Some("Authorization 付きのリクエスト")
    } else {
        None
    };
    if let Some(reason) = reason.filter(|_| !forbidden) {
        found.add(CACHEABLE_SENSITIVE, format!("{}（{reason}）", ctx.path));
    }
}

/// Set-Cookie の属性（Secure・HttpOnly・SameSite・Domain）
fn check_cookies(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    for cookie in header_values(&res.head, "set-cookie") {
        let mut parts = cookie.split(';');
        let name = parts.next().and_then(|p| p.split_once('=')).map(|(n, _)| n.trim()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if let Some((_, v)) = cookie.split(';').next().and_then(|p| p.split_once('=')) {
            found.check_serialized(&format!("Set-Cookie {name}"), &url_decode(v.trim().as_bytes()));
        }
        // (属性名（小文字）, 値)
        let attrs: Vec<(String, &str)> = parts
            .map(|a| {
                let (n, v) = a.split_once('=').unwrap_or((a, ""));
                (n.trim().to_ascii_lowercase(), v.trim())
            })
            .collect();
        let has = |a: &str| attrs.iter().any(|(n, _)| n == a);
        let value = |a: &str| attrs.iter().find(|(n, _)| n == a).map(|(_, v)| *v);
        // 削除用（過去の有効期限）の Cookie は対象外
        if cookie.to_ascii_lowercase().contains("expires=thu, 01 jan 1970") || cookie.to_ascii_lowercase().contains("max-age=0") {
            continue;
        }
        if ctx.https && !has("secure") {
            found.add(COOKIE_NO_SECURE, name);
        }
        if !has("httponly") {
            found.add(COOKIE_NO_HTTPONLY, name);
        }
        match value("samesite") {
            None => found.add(COOKIE_NO_SAMESITE, name),
            Some(v) if v.eq_ignore_ascii_case("none") && !has("secure") => found.add(COOKIE_SAMESITE_NONE_INSECURE, name),
            Some(_) => {}
        }
        // 先頭の . は無視される（.example.com も example.com も同じ）
        if let Some(domain) = value("domain").map(|d| d.trim_start_matches('.').to_ascii_lowercase())
            && !domain.is_empty()
            && !domain.eq_ignore_ascii_case(ctx.exchange.host)
        {
            found.add(COOKIE_BROAD_DOMAIN, format!("{name}（Domain={domain}）"));
        }
    }
}

/// 3xx の Location が、パラメータで渡した別ホストの URL か
fn check_open_redirect(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    if !(300..400).contains(&res.status) {
        return;
    }
    let Some(location) = res.header("location") else { return };
    let Some(to) = host_of(location).filter(|h| !h.eq_ignore_ascii_case(ctx.exchange.host)) else { return };
    for (name, value) in &ctx.params {
        if OAUTH_REDIRECT_PARAMS.contains(&name.as_str()) {
            continue;
        }
        if host_of(value).is_some_and(|h| h.eq_ignore_ascii_case(&to)) {
            found.add(OPEN_REDIRECT, format!("パラメータ {name} → Location: {location}"));
        }
    }
}

/// 絶対 URL（`https://host/...`）・スキーム省略（`//host/...`）のホスト名。相対 URL なら None。
fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = ["https://", "http://", "//"]
        .iter()
        .find_map(|p| url.get(..p.len()).filter(|s| s.eq_ignore_ascii_case(p)).map(|_| &url[p.len()..]))?;
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().map(|h| &h[1..]).unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn check_cors(ctx: &Ctx<'_>, res: &Response<'_>, found: &mut Found) {
    match res.header("access-control-allow-origin") {
        Some("*") => found.add(CORS_WILDCARD, "Access-Control-Allow-Origin: *"),
        Some(allowed) => {
            let creds = res.header("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let origin = header_value(&ctx.req_head, "origin");
            let exchange = ctx.exchange;
            if creds
                && origin.is_some_and(|o| o == allowed && !o.eq_ignore_ascii_case(&format!("{}://{}", exchange.scheme, exchange.host)))
            {
                found.add(CORS_REFLECT, format!("Origin: {allowed}"));
            } else if creds && allowed.eq_ignore_ascii_case("null") {
                found.add(CORS_REFLECT, "Access-Control-Allow-Origin: null");
            }
        }
        None => {}
    }
}
