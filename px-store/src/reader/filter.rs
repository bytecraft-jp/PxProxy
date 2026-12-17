//! ログ検索の条件、入力検証、SQL の WHERE 句。

use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use rusqlite::types::Value;

use super::{REGEXP_FN, SCOPE_FN};
use crate::{FlowKind, RowColor};

/// ステータスの大分類。値はビット位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusClass {
    /// 1xx / 2xx
    Ok = 0,
    Redirect = 1,
    ClientError = 2,
    ServerError = 3,
    /// レスポンス無し（接続エラー等）
    NoResponse = 4,
}

impl StatusClass {
    pub const ALL: [StatusClass; 5] = [Self::Ok, Self::Redirect, Self::ClientError, Self::ServerError, Self::NoResponse];

    pub fn bit(self) -> u32 {
        1 << self as u8
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "2xx",
            Self::Redirect => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
            Self::NoResponse => "エラー",
        }
    }

    fn sql(self) -> &'static str {
        match self {
            Self::Ok => "status < 300",
            Self::Redirect => "(status >= 300 AND status < 400)",
            Self::ClientError => "(status >= 400 AND status < 500)",
            Self::ServerError => "status >= 500",
            Self::NoResponse => "status IS NULL",
        }
    }
}

/// メソッドの分類。値はビット位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MethodClass {
    Get = 0,
    Post = 1,
    Put = 2,
    Patch = 3,
    Delete = 4,
    Options = 5,
    Head = 6,
    /// 上記以外（CONNECT など）
    Other = 7,
}

impl MethodClass {
    pub const ALL: [MethodClass; 8] =
        [Self::Get, Self::Post, Self::Put, Self::Patch, Self::Delete, Self::Options, Self::Head, Self::Other];
    /// `Other` 以外の名前（値の順）
    const NAMED: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];

    pub fn bit(self) -> u32 {
        1 << self as u8
    }

    pub fn label(self) -> &'static str {
        Self::NAMED.get(self as usize).copied().unwrap_or("その他")
    }

    fn sql(self) -> String {
        match self {
            Self::Other => {
                let names: Vec<String> = Self::NAMED.iter().map(|n| format!("'{n}'")).collect();
                format!("method NOT IN ({})", names.join(","))
            }
            m => format!("method = '{}'", m.label()),
        }
    }
}

pub const ALL_KINDS: u32 = (1 << FlowKind::ALL.len()) - 1;
pub const ALL_STATUS: u32 = (1 << StatusClass::ALL.len()) - 1;
pub const ALL_METHODS: u32 = (1 << MethodClass::ALL.len()) - 1;
/// `Filter::colors` の「色なし」のビット
pub const NO_COLOR: u32 = 1;
pub const ALL_COLORS: u32 = (1 << (RowColor::ALL.len() + 1)) - 1;

/// 本文検索の対象。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchIn {
    #[default]
    Both,
    Request,
    Response,
}

/// ヘッダと Body（Content-Encoding を展開したもの）の検索条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContentQuery {
    pub text: String,
    /// `text` を正規表現として扱う
    pub regex: bool,
    /// 大文字小文字を区別する
    pub case_sensitive: bool,
    pub target: SearchIn,
}

impl ContentQuery {
    pub fn is_active(&self) -> bool {
        !self.text.is_empty()
    }

    pub(super) fn compile(&self) -> std::result::Result<BytesRegex, regex::Error> {
        let pattern = if self.regex { self.text.clone() } else { regex::escape(&self.text) };
        BytesRegexBuilder::new(&pattern).case_insensitive(!self.case_sensitive).build()
    }
}

/// 一覧の絞り込み条件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// host / target の部分一致（大文字小文字無視）
    pub text: String,
    /// `text` を正規表現として host / target に照合する（大文字小文字無視）
    pub text_regex: bool,
    /// 表示する FlowKind のビットマスク
    pub kinds: u32,
    /// 表示する StatusClass のビットマスク
    pub status: u32,
    /// 表示する MethodClass のビットマスク
    pub methods: u32,
    /// 表示する色のビットマスク（`NO_COLOR` と `RowColor::bit`）
    pub colors: u32,
    /// メモのある行だけ
    pub noted_only: bool,
    /// Response の Body の長さ（バイト、両端を含む）
    pub length: (Option<u64>, Option<u64>),
    /// 所要時間（ミリ秒、両端を含む）
    pub duration_ms: (Option<u64>, Option<u64>),
    /// ヘッダ・Body の検索。SQL では調べられないので `Reader::scan_after` が少しずつ調べる
    pub content: ContentQuery,
    /// 診断対象（`Reader::set_scope` で登録した判定）に含まれるものだけ
    pub in_scope_only: bool,
    /// サイトマップで選んだホスト・パス配下だけ
    pub site: Option<SiteFilter>,
    /// この ID の通信だけ（サイトマップの画面ツリーで選んだ画面）
    pub ids: Option<Vec<i64>>,
}

/// サイトマップのノード（ホスト、またはその下のパス）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SiteFilter {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// `/a/b` ならそのパスと `/a/b/…`・`/a/b?…`。空ならホスト全体
    pub path: String,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            text: String::new(),
            text_regex: false,
            kinds: ALL_KINDS,
            status: ALL_STATUS,
            methods: ALL_METHODS,
            colors: ALL_COLORS,
            noted_only: false,
            length: (None, None),
            duration_ms: (None, None),
            content: ContentQuery::default(),
            in_scope_only: false,
            site: None,
            ids: None,
        }
    }
}

impl Filter {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// 正規表現の誤りなど、この条件では検索できない理由。
    pub fn error(&self) -> Option<String> {
        if self.text_regex
            && !self.text.is_empty()
            && let Err(e) = regex::RegexBuilder::new(&self.text).case_insensitive(true).build()
        {
            return Some(format!("ホスト / パスの正規表現: {e}"));
        }
        if self.content.is_active()
            && let Err(e) = self.content.compile()
        {
            return Some(format!("本文検索の正規表現: {e}"));
        }
        None
    }

    /// WHERE 句（id > ?1 に続く条件）と ?2 以降のパラメータ。マスク値は整数リテラルで埋め込む。
    /// `content` は含まない（`Reader::scan_after` が行ごとに調べる）。
    pub(super) fn where_clause(&self) -> (String, Vec<Value>) {
        let mut sql = String::new();
        let mut params: Vec<Value> = Vec::new();
        let mut param = |v: Value| {
            params.push(v);
            format!("?{}", params.len() + 1)
        };
        if self.kinds & ALL_KINDS != ALL_KINDS {
            let kinds: Vec<String> =
                FlowKind::ALL.iter().filter(|k| self.kinds & k.bit() != 0).map(|k| (*k as u8).to_string()).collect();
            sql.push_str(&format!(" AND kind IN ({})", kinds.join(",")));
        }
        if self.status & ALL_STATUS != ALL_STATUS {
            let parts: Vec<&str> = StatusClass::ALL.iter().filter(|s| self.status & s.bit() != 0).map(|s| s.sql()).collect();
            push_any(&mut sql, &parts);
        }
        if self.methods & ALL_METHODS != ALL_METHODS {
            let parts: Vec<String> =
                MethodClass::ALL.iter().filter(|m| self.methods & m.bit() != 0).map(|m| m.sql()).collect();
            push_any(&mut sql, &parts);
        }
        if self.colors & ALL_COLORS != ALL_COLORS {
            let mut parts = Vec::new();
            if self.colors & NO_COLOR != 0 {
                parts.push("color IS NULL".to_string());
            }
            let colors: Vec<String> =
                RowColor::ALL.iter().filter(|h| self.colors & h.bit() != 0).map(|h| (*h as u8).to_string()).collect();
            if !colors.is_empty() {
                parts.push(format!("color IN ({})", colors.join(",")));
            }
            push_any(&mut sql, &parts);
        }
        if self.noted_only {
            sql.push_str(" AND note IS NOT NULL AND note != ''");
        }
        // 所要時間は ms の整数で表示しているので、上限は「その ms の終わり」まで含める
        for (column, (min, max), unit) in [("res_body_len", self.length, 1), ("duration_us", self.duration_ms, 1000)] {
            let clamp = |v: u64| v.min(i64::MAX as u64);
            if let Some(min) = min {
                sql.push_str(&format!(" AND {column} >= {}", clamp(min.saturating_mul(unit))));
            }
            if let Some(max) = max {
                sql.push_str(&format!(" AND {column} < {}", clamp(max.saturating_add(1).saturating_mul(unit))));
            }
        }
        if self.in_scope_only {
            sql.push_str(&format!(" AND {SCOPE_FN}(host, target)"));
        }
        if !self.text.is_empty() {
            if self.text_regex {
                let p = param(Value::Text(self.text.clone()));
                sql.push_str(&format!(" AND ({REGEXP_FN}({p}, host) OR {REGEXP_FN}({p}, target))"));
            } else {
                let p = param(Value::Text(like_pattern(&self.text)));
                sql.push_str(&format!(" AND (host LIKE {p} ESCAPE '\\' OR target LIKE {p} ESCAPE '\\')"));
            }
        }
        if let Some(site) = &self.site {
            let (scheme, host, port) = (
                param(Value::Text(site.scheme.clone())),
                param(Value::Text(site.host.clone())),
                param(Value::Integer(site.port.into())),
            );
            sql.push_str(&format!(" AND scheme = {scheme} AND host = {host} AND port = {port}"));
            if !site.path.is_empty() {
                let path = site.path.trim_end_matches('/');
                let exact = param(Value::Text(path.to_string()));
                let dir = param(Value::Text(format!("{path}/")));
                let query = param(Value::Text(format!("{path}?")));
                // substr は文字単位なので、文字数で切り出して比べる
                let n = path.chars().count() + 1;
                sql.push_str(&format!(" AND (target = {exact} OR substr(target, 1, {n}) IN ({dir}, {query}))"));
            }
        }
        if let Some(ids) = &self.ids {
            let ids: Vec<String> = ids.iter().map(i64::to_string).collect();
            let parts: &[String] = if ids.is_empty() { &[] } else { &[format!("id IN ({})", ids.join(","))] };
            push_any(&mut sql, parts);
        }
        (sql, params)
    }
}

/// `AND (a OR b …)`。どれも無ければ何も一致しない。
fn push_any(sql: &mut String, parts: &[impl AsRef<str>]) {
    if parts.is_empty() {
        sql.push_str(" AND 0");
    } else {
        let parts: Vec<&str> = parts.iter().map(AsRef::as_ref).collect();
        sql.push_str(&format!(" AND ({})", parts.join(" OR ")));
    }
}

fn like_pattern(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    format!("%{escaped}%")
}
