//! JavaScript・HTML に書かれた API のパスを抜き出し、記録済みの通信と突き合わせる。通信はしない。

use std::collections::HashSet;
use std::sync::LazyLock;

use px_store::Reader;
use regex::Regex;

use super::super::screen_map::resolve;
use crate::endpoint_stats::normalize;

/// 引用符で囲まれた、`/` か `http(s)://` で始まる文字列。前に付いた呼び出し（`.post(` など）も取る。
/// 正規表現や HTML の断片を拾わないよう、パスに使う文字だけで閉じ引用符まで続くものに限る。
static PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    let path = r"((?:https?://[\w.\-]+(?::\d+)?)?/(?:[\w\-.~%@:/]|\$\{[^}`]{1,80}\})+)(?:\?[^\x22'`\s<>]*)?";
    Regex::new(&format!(r"(?:\b(?i:(get|post|put|patch|delete|open|ajax|fetch))\s*\(\s*(?:[\x22'](\w+)[\x22']\s*,\s*)?)?(?:\x22{path}\x22|'{path}'|`{path}`)")).expect("valid regex")
});
/// `fetch("/x", { method: "POST" })` のように、パスの直後に書かれたメソッド
static METHOD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*,\s*\{[^{}]{0,200}?\bmethod\s*:\s*["'](\w+)["']"#).expect("valid regex"));
static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{[^}]*\}").expect("valid regex"));

/// API ではない静的ファイル
const STATIC: &[&str] = &["js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "woff", "woff2", "ttf", "eot", "mp4", "webm", "mp3", "wasm"];
const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Api {
    pub method: Option<&'static str>,
    /// `${…}` は `{…}` にまとめてある
    pub path: String,
}

pub(super) fn is_source(content_type: &str, target: &str) -> bool {
    let path = target.split('?').next().unwrap_or("");
    let ct = content_type.to_ascii_lowercase();
    ct.contains("javascript") || ct.contains("ecmascript") || ct.contains("html") || path.ends_with(".js") || path.ends_with(".mjs")
}

fn method(name: &str) -> Option<&'static str> {
    METHODS.iter().copied().find(|m| m.eq_ignore_ascii_case(name))
}

pub(super) fn extract(source: &str) -> Vec<Api> {
    let mut out = Vec::new();
    for c in PATH_RE.captures_iter(source) {
        let Some(path) = (3..=5).find_map(|i| c.get(i)).map(|m| m.as_str()) else { continue };
        let path = PLACEHOLDER_RE.replace_all(path, "{…}").into_owned();
        let last = path.rsplit('/').next().unwrap_or("");
        let extension = last.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        let letters = path.chars().filter(|c| c.is_ascii_alphabetic()).count();
        if letters < 2 || extension.is_some_and(|e| STATIC.contains(&e.as_str())) {
            continue;
        }
        let end = c.get(0).expect("whole match").end();
        let method = METHOD_RE.captures(&source[end..]).and_then(|m| method(&m[1]))
            .or_else(|| c.get(2).and_then(|m| method(m.as_str())))
            .or_else(|| c.get(1).and_then(|m| method(m.as_str())));
        let api = Api { method, path };
        if !out.contains(&api) {
            out.push(api);
        }
    }
    out
}

/// 記録済みの通信の (オリジン, パス)。
#[derive(Default)]
pub(super) struct Recorded {
    origins: HashSet<String>,
    paths: HashSet<(String, String)>,
}

impl Recorded {
    pub(super) fn load(reader: &Reader) -> Result<Self, String> {
        let mut out = Self::default();
        for r in reader.endpoint_rows_after(0, false).map_err(|e| e.to_string())? {
            let origin = px_store::url::origin(&r.scheme, &r.host, r.port);
            out.paths.insert((origin.clone(), shape(&r.target)));
            out.origins.insert(origin);
        }
        Ok(out)
    }

    /// `page` に書かれた `path` の (記録の有無, URL)。通信したことの無いホスト（外部の CDN など）は None。
    pub(super) fn check(&self, page: &str, path: &str) -> Option<(&'static str, String)> {
        let full = resolve(page, path)?;
        let at = full.find("://").map(|i| i + 3)?;
        let (origin, target) = full.split_at(full[at..].find('/').map_or(full.len(), |i| at + i));
        if !self.origins.contains(origin) {
            return None;
        }
        let known = self.paths.contains(&(origin.to_string(), shape(target)));
        Some((if known { "記録あり" } else { "記録なし" }, full))
    }
}

/// ID や `${…}` を含む区切りを同じものとして比べるための形。
fn shape(target: &str) -> String {
    let (path, _) = normalize(target);
    path.trim_end_matches('/').split('/').map(|s| if s.contains('{') { "{}" } else { s }).collect::<Vec<_>>().join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_paths_are_taken_from_scripts() {
        let js = r#"
            fetch("/api/items?limit=5"); fetch('/api/orders', { headers: h, method: 'POST' });
            axios.delete(`/api/users/${user.id}/tokens`); xhr.open("PUT", "/api/profile");
            const base = "https://api.example.test/v1/me"; load("/img/logo.png"); s.replace(/"/g, "/");
            const html = "</div>"; const date = "/12/"; $.get("/api/items?limit=5");
        "#;
        let list: Vec<_> = extract(js).into_iter().map(|a| (a.method.unwrap_or("?"), a.path)).collect();
        let e = |m, p: &str| (m, p.to_string());
        assert_eq!(list, [
            e("?", "/api/items"),
            e("POST", "/api/orders"),
            e("DELETE", "/api/users/{…}/tokens"),
            e("PUT", "/api/profile"),
            e("?", "https://api.example.test/v1/me"),
            e("GET", "/api/items"),
        ]);
    }

    #[test]
    fn recorded_paths_are_matched_by_shape() {
        let origin = "https://shop.test".to_string();
        let recorded = Recorded { origins: [origin.clone()].into(), paths: [(origin.clone(), shape("/api/users/15/tokens?x=1")), (origin, shape("/api/items/"))].into() };
        let check = |p| recorded.check("https://shop.test/js/app.js", p);
        assert_eq!(check("/api/users/{…}/tokens").unwrap().0, "記録あり");
        assert_eq!(check("/api/items").unwrap().0, "記録あり");
        assert_eq!(check("/api/admin"), Some(("記録なし", "https://shop.test/api/admin".into())));
        assert_eq!(check("https://cdn.example/x/y"), None);
    }
}
