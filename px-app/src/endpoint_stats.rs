//! エンドポイント集計: パスの ID らしい部分を `{id}` などにまとめ、メソッド + ホスト + パスごとに
//! 件数・ステータス・所要時間・Response の長さ・Query のパラメータ名を数える。

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use px_store::{EndpointRow, FlowSource};

/// まとめる単位。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointKey {
    pub host: String,
    pub scheme: String,
    pub port: u16,
    /// ID らしい部分を置き換えたパス（Query は含まない）
    pub path: String,
    pub method: String,
}

/// ステータスの分類（`EndpointStats::status` の添字）。
pub const STATUS_LABELS: [&str; 5] = ["2xx", "3xx", "4xx", "5xx", "ERR"];

fn status_index(status: Option<u16>) -> usize {
    match status {
        Some(s) if s < 300 => 0,
        Some(s) if s < 400 => 1,
        Some(s) if s < 500 => 2,
        Some(_) => 3,
        None => 4,
    }
}

#[derive(Debug, Clone, Default)]
pub struct EndpointStats {
    /// 通信の ID（古い順）
    pub ids: Vec<i64>,
    /// `STATUS_LABELS` ごとの件数
    pub status: [u32; 5],
    pub duration_sum_us: i64,
    pub duration_max_us: i64,
    pub len_min: i64,
    pub len_max: i64,
    /// Query のパラメータ名
    pub params: BTreeSet<String>,
}

impl EndpointStats {
    pub fn count(&self) -> usize {
        self.ids.len()
    }

    pub fn avg_ms(&self) -> i64 {
        self.duration_sum_us / self.ids.len().max(1) as i64 / 1000
    }

    pub fn max_ms(&self) -> i64 {
        self.duration_max_us / 1000
    }

    /// 4xx・5xx・エラーの件数
    pub fn errors(&self) -> u32 {
        self.status[2] + self.status[3] + self.status[4]
    }

    fn add(&mut self, r: &EndpointRow, params: Vec<String>) {
        if self.ids.is_empty() {
            self.len_min = r.res_body_len;
        }
        self.ids.push(r.id);
        self.status[status_index(r.status)] += 1;
        self.duration_sum_us += r.duration_us;
        self.duration_max_us = self.duration_max_us.max(r.duration_us);
        self.len_min = self.len_min.min(r.res_body_len);
        self.len_max = self.len_max.max(r.res_body_len);
        self.params.extend(params);
    }
}

/// 集計の結果。記録が増えたら `add` で足す。
#[derive(Default)]
pub struct EndpointAggregate {
    pub groups: BTreeMap<EndpointKey, EndpointStats>,
    /// この ID まで足した
    pub last_id: i64,
    pub checked_until: i64,
    pub coverage_counts: [usize;3],
    sent: BTreeSet<EndpointKey>,
    flow_keys: BTreeMap<i64, EndpointKey>,
    flagged: BTreeMap<EndpointKey, (usize,usize)>,
}

impl EndpointAggregate {
    /// 検出件数と、検出を含む通信の数。
    pub fn findings(&self, key: &EndpointKey) -> (usize,usize) {
        self.flagged.get(key).copied().unwrap_or_default()
    }

    pub fn coverage(&self, key: &EndpointKey) -> &'static str {
        if self.flagged.contains_key(key) { "要確認" }
        else if self.sent.contains(key) { "実施済み" }
        else { "未実施" }
    }

    pub fn update_flags(&mut self, counts: &[(i64,usize)], upto: i64) {
        for &(id,count) in counts {
            if let Some(k) = self.flow_keys.get(&id) {
                let (findings, flows) = self.flagged.entry(k.clone()).or_default();
                *findings += count;
                *flows += 1;
            }
        }
        // 調査済みの通信は再走査まで ID → キーを保持する必要がない。
        if self.flow_keys.last_key_value().is_some_and(|(&id,_)| id <= upto) {
            self.flow_keys.clear();
        } else {
            self.flow_keys = self.flow_keys.split_off(&upto.saturating_add(1));
        }
        self.checked_until = upto;
        self.coverage_counts = [0;3];
        for key in self.groups.keys() {
            let index = match self.coverage(key) { "要確認" => 2, "実施済み" => 1, _ => 0 };
            self.coverage_counts[index] += 1;
        }
    }

    /// 通信を足す。`include_sent` が false なら Repeater / Intruder / 権限チェックから送ったものは数えない。
    pub fn add(&mut self, rows: &[EndpointRow], include_sent: bool) {
        for r in rows {
            self.last_id = self.last_id.max(r.id);
            let (path, params) = normalize(&r.target);
            let key = EndpointKey { host: r.host.clone(), scheme: r.scheme.clone(), port: r.port, path, method: r.method.clone() };
            self.flow_keys.insert(r.id, key.clone());
            if matches!(r.source, FlowSource::Repeater | FlowSource::Intruder | FlowSource::AccessCheck | FlowSource::Check) {
                self.sent.insert(key.clone());
                if !include_sent { continue; }
            }
            self.groups.entry(key).or_default().add(r, params);
        }
    }
}

/// パスの ID らしい区切りを置き換え、Query のパラメータ名と一緒に返す。
pub fn normalize(target: &str) -> (String, Vec<String>) {
    let (path, query) = match target.split('#').next().unwrap_or("").split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.split('#').next().unwrap_or(""), ""),
    };
    let path = if path.is_empty() { "/" } else { path };
    let normalized: Vec<Cow<'_, str>> = path.split('/').map(normalize_segment).collect();
    let params = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').map_or(p, |(n, _)| n).to_string())
        .collect();
    (normalized.join("/"), params)
}

/// パスの 1 区切り。`123` → `{id}`、UUID → `{uuid}`、長い 16 進 → `{hex}`、長い英数字の並び → `{token}`。
/// `123.json` のような拡張子は残す。
fn normalize_segment(seg: &str) -> Cow<'_, str> {
    let (stem, ext) = match seg.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && (1..=5).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()) => (s, Some(e)),
        _ => (seg, None),
    };
    let Some(placeholder) = placeholder(stem) else { return Cow::Borrowed(seg) };
    match ext {
        Some(e) => Cow::Owned(format!("{placeholder}.{e}")),
        None => Cow::Borrowed(placeholder),
    }
}

fn placeholder(s: &str) -> Option<&'static str> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    if b.iter().all(u8::is_ascii_digit) {
        return Some("{id}");
    }
    let is_uuid = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() });
    if is_uuid {
        return Some("{uuid}");
    }
    if b.len() >= 16 && b.iter().all(u8::is_ascii_hexdigit) {
        return Some("{hex}");
    }
    let token_char = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'~' | b'=' | b'%');
    if b.len() >= 20 && b.iter().all(token_char) && b.iter().any(u8::is_ascii_digit) && b.iter().any(u8::is_ascii_alphabetic) {
        return Some("{token}");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: i64, method: &str, target: &str, status: Option<u16>, ms: i64, len: i64) -> EndpointRow {
        EndpointRow {
            id,
            source: FlowSource::Proxy,
            scheme: "https".into(),
            host: "api.example.com".into(),
            port: 443,
            method: method.into(),
            target: target.into(),
            status,
            duration_us: ms * 1000,
            res_body_len: len,
        }
    }

    #[test]
    fn coverage_includes_hidden_sent_rows_and_prioritizes_flags() {
        let mut agg = EndpointAggregate::default();
        agg.add(&[row(1,"GET","/users/1",Some(200),1,8)], false);
        let k = agg.groups.keys().next().unwrap().clone();
        assert_eq!(agg.coverage(&k),"未実施");
        let mut sent = row(2,"GET","/users/2",Some(200),2,9);
        sent.source = FlowSource::Repeater;
        agg.add(&[sent],false);
        assert_eq!(agg.groups[&k].count(),1);
        assert_eq!(agg.coverage(&k),"実施済み");
        agg.update_flags(&[(2,3)],2);
        assert_eq!(agg.findings(&k),(3,1));
        assert_eq!(agg.coverage(&k),"要確認");
    }

    #[test]
    fn normalizes_ids() {
        assert_eq!(normalize("/users/123/posts/42.json?x=1&y&x=2"), ("/users/{id}/posts/{id}.json".into(), vec!["x".into(), "y".into(), "x".into()]));
        assert_eq!(normalize("/o/3f2504e0-4f89-11d3-9a0c-0305e82c3301").0, "/o/{uuid}");
        assert_eq!(normalize("/b/5d41402abc4b2a76b9719d911017c592").0, "/b/{hex}");
        assert_eq!(normalize("/s/eyJhbGciOiJIUzI1NiJ9xyz").0, "/s/{token}");
        assert_eq!(normalize("/v1/users/me").0, "/v1/users/me", "ID らしくないものは残す");
        assert_eq!(normalize("/assets/app.min.js").0, "/assets/app.min.js");
        assert_eq!(normalize("").0, "/");
        assert_eq!(normalize("/a/#frag").0, "/a/");
    }

    #[test]
    fn aggregates_by_method_and_path() {
        let mut agg = EndpointAggregate::default();
        let mut sent = row(5, "GET", "/users/9", Some(200), 1, 1);
        sent.source = FlowSource::Repeater;
        agg.add(
            &[
                row(1, "GET", "/users/1", Some(200), 10, 100),
                row(2, "GET", "/users/2?expand=1", Some(404), 30, 20),
                row(3, "DELETE", "/users/2", None, 5, 0),
                row(4, "GET", "/users/3", Some(500), 50, 300),
                sent,
            ],
            false,
        );
        assert_eq!(agg.last_id, 5);
        assert_eq!(agg.groups.len(), 2);
        let get = &agg.groups[&EndpointKey { host: "api.example.com".into(), scheme: "https".into(), port: 443, path: "/users/{id}".into(), method: "GET".into() }];
        assert_eq!(get.ids, [1, 2, 4], "Repeater の送信は数えない");
        assert_eq!(get.status, [1, 0, 1, 1, 0]);
        assert_eq!((get.avg_ms(), get.max_ms(), get.len_min, get.len_max, get.errors()), (30, 50, 20, 300, 2));
        assert_eq!(get.params.iter().collect::<Vec<_>>(), ["expand"]);
    }
}
