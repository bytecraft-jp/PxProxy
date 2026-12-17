//! 使われている技術の検出（`tech`）から、ホスト × 製品 × バージョンの一覧を作る。報告書に貼る CSV と、
//! 公開されている脆弱性を調べるための検索リンクを出す。脆弱性のデータベースは持たない。

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::codec::url_encode;

/// `製品名 1.2.3` / `製品名/1.2.3` / `製品名(1.2.3)` / `製品名-1.2.3`（jQuery のファイル名など）の、製品名とバージョン
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([a-z][a-z0-9_.+-]*?)[/ (_-]v?(\d+(?:\.\d+)+(?:-[a-z0-9.]+)?)").expect("valid regex")
});

/// 1 行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRow {
    pub host: String,
    pub product: String,
    /// 分からなければ空
    pub version: String,
    /// 判定の根拠（最初に見つかった理由）
    pub evidence: String,
    /// 根拠になった通信の数
    pub flows: usize,
}

/// 検出の detail（`技術名（理由）`）を、技術名と理由に分ける。
pub fn split_tech(detail: &str) -> (&str, &str) {
    detail.split_once('（').map_or((detail, ""), |(n, r)| (n, r.strip_suffix('）').unwrap_or(r)))
}

/// 英数字だけを小文字で（`Microsoft-IIS` → `microsoftiis`）
fn norm(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

/// 技術名と理由から (製品名, バージョン) を求める。
/// 理由に複数の部品が並ぶとき（`Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2`）は、製品名が合うものだけを使う。
pub fn product_version(name: &str, reason: &str) -> (String, String) {
    let name = name.trim();
    // X-Powered-By・generator の値がそのまま技術名になったもの（`WordPress 6.4.2`）
    if let Some(c) = VERSION.captures(name)
        && c.get(0).is_some_and(|m| m.end() == name.len())
    {
        return (name[..c.get(1).expect("group").end()].trim().to_string(), c[2].to_string());
    }
    let whole = norm(name);
    let first = norm(name.split_whitespace().next().unwrap_or(""));
    let version = VERSION
        .captures_iter(reason)
        .find(|c| {
            let word = norm(&c[1]);
            !word.is_empty() && (word == whole || word == first)
        })
        .map(|c| c[2].to_string())
        .unwrap_or_default();
    (name.to_string(), version)
}

/// (ホスト, detail, 通信の ID) の並びから一覧を作る。同じ通信の同じ製品・バージョンは 1 回と数える。
pub fn version_report<'a>(items: impl IntoIterator<Item = (&'a str, &'a str, i64)>) -> Vec<VersionRow> {
    // (ホスト, 製品, バージョン) → (根拠, 通信)
    let mut map: BTreeMap<(String, String, String), (String, Vec<i64>)> = BTreeMap::new();
    for (host, detail, flow) in items {
        let (name, reason) = split_tech(detail);
        let (product, version) = product_version(name, reason);
        let entry = map.entry((host.to_string(), product, version)).or_insert_with(|| (reason.to_string(), Vec::new()));
        if !entry.1.contains(&flow) {
            entry.1.push(flow);
        }
    }
    // バージョンが分かった製品は、同じホストの「バージョン不明」の行を出さない
    let known: Vec<(String, String)> =
        map.keys().filter(|(_, _, v)| !v.is_empty()).map(|(h, p, _)| (h.clone(), p.clone())).collect();
    map.into_iter()
        .filter(|((h, p, v), _)| !v.is_empty() || !known.contains(&(h.clone(), p.clone())))
        .map(|((host, product, version), (evidence, flows))| VersionRow { host, product, version, evidence, flows: flows.len() })
        .collect()
}

/// 公開されている脆弱性を調べる検索リンク (名前, URL)。
pub fn search_links(product: &str, version: &str) -> Vec<(&'static str, String)> {
    // 「Gunicorn (Python)」の括弧書きは検索語に入れない
    let product = product.split(" (").next().unwrap_or(product).trim();
    let query = format!("{product} {version}");
    let q = url_encode(query.trim().as_bytes(), false);
    vec![("NVD", format!("https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query={q}"))]
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

/// 報告書に貼る CSV（見出し付き、改行は CRLF）。
pub fn to_csv(rows: &[VersionRow]) -> String {
    let mut out = String::from("ホスト,製品,バージョン,根拠,通信数\r\n");
    for r in rows {
        let fields = [csv_field(&r.host), csv_field(&r.product), csv_field(&r.version), csv_field(&r.evidence), r.flows.to_string()];
        out.push_str(&fields.join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pv(detail: &str) -> (String, String) {
        let (n, r) = split_tech(detail);
        product_version(n, r)
    }

    #[test]
    fn versions_belong_to_their_product() {
        let server = "server: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2";
        assert_eq!(pv(&format!("Apache HTTP Server（{server}）")), ("Apache HTTP Server".into(), "2.4.58".into()));
        assert_eq!(pv(&format!("PHP（{server}）")), ("PHP".into(), "8.1.2".into()));
        assert_eq!(pv(&format!("OpenSSL（{server}）")), ("OpenSSL".into(), "3.0.2".into()));
        assert_eq!(pv("nginx（server: nginx/1.18.0 (Ubuntu)）"), ("nginx".into(), "1.18.0".into()));
        assert_eq!(pv("Microsoft IIS（server: Microsoft-IIS/10.0）"), ("Microsoft IIS".into(), "10.0".into()));
        assert_eq!(pv("Next.js（x-powered-by: Next.js 14.0.1）"), ("Next.js".into(), "14.0.1".into()));
        assert_eq!(pv("jQuery（HTML: <script src=\"/js/jquery-3.6.0.min.js\">）"), ("jQuery".into(), "3.6.0".into()));
        // Coyote のバージョンは Tomcat のバージョンではない
        assert_eq!(pv("Apache Tomcat（server: Apache-Coyote/1.1）"), ("Apache Tomcat".into(), String::new()));
        assert_eq!(pv("Cloudflare（server: cloudflare）"), ("Cloudflare".into(), String::new()));
        // generator の値がそのまま技術名になったもの
        assert_eq!(pv("WordPress 6.4.2（HTML: <meta name=\"generator\" content=\"WordPress 6.4.2\">）"), ("WordPress".into(), "6.4.2".into()));
    }

    #[test]
    fn report_groups_hosts_and_writes_csv() {
        let items = [
            ("a.example", "nginx（server: nginx/1.18.0）", 1),
            ("a.example", "nginx（server: nginx/1.18.0）", 1),
            ("a.example", "nginx（server: nginx/1.18.0）", 2),
            ("a.example", "nginx（server: nginx）", 3),
            ("b.example", "nginx（server: nginx）", 4),
            ("b.example", "PHP（x-powered-by: PHP/8.1.2, \"x\"）", 4),
        ];
        let rows = version_report(items);
        let short: Vec<_> = rows.iter().map(|r| (r.host.as_str(), r.product.as_str(), r.version.as_str(), r.flows)).collect();
        assert_eq!(
            short,
            [("a.example", "nginx", "1.18.0", 2), ("b.example", "PHP", "8.1.2", 1), ("b.example", "nginx", "", 1)],
            "バージョンが分かったホストの「不明」行は出さない"
        );
        let csv = to_csv(&rows);
        assert!(csv.starts_with("ホスト,製品,バージョン,根拠,通信数\r\n"));
        assert!(csv.contains("b.example,PHP,8.1.2,\"x-powered-by: PHP/8.1.2, \"\"x\"\"\",1\r\n"), "{csv}");
        let links = search_links("Gunicorn (Python)", "20.1.0");
        assert!(links[0].1.ends_with("query=Gunicorn%2020.1.0"), "{links:?}");
    }
}
