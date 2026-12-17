//! シリアライズされたオブジェクト（Java・PHP・.NET・Python・Ruby）の検出

use std::sync::LazyLock;

use regex::bytes::Regex;

use super::{Found, SERIALIZED_OBJECT};
use crate::codec::base64_decode;

/// PHP の serialize() の配列・オブジェクト（`a:2:{` / `O:4:"User":1:{`）
static PHP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:a:\d+:\{|O:\d+:"[A-Za-z_\\][\w\\]*":\d+:\{)"#).expect("valid regex"));

/// Base64 として調べる値の長さの下限（短い値は偶然一致しやすい）
const MIN_BASE64: usize = 12;

impl Found {
    /// `value` がシリアライズ形式のデータか調べる。`place` は見つかった場所（「パラメータ data」など）。
    pub(super) fn check_serialized(&mut self, place: &str, value: &[u8]) {
        match kind_of(value) {
            Some((kind, None)) => self.add(SERIALIZED_OBJECT, format!("{place}: {kind}")),
            Some((kind, Some(encoding))) => self.add(SERIALIZED_OBJECT, format!("{place}: {kind}（{encoding}）")),
            None => {}
        }
    }
}

/// シリアライズ形式の種類と、その符号化（そのままなら None）。そのまま・16 進・Base64 のどれでも見る。
fn kind_of(value: &[u8]) -> Option<(&'static str, Option<&'static str>)> {
    let value = value.trim_ascii();
    if let Some(kind) = raw_kind(value) {
        return Some((kind, None));
    }
    if value.len() >= 8 && value[..8].eq_ignore_ascii_case(b"aced0005") {
        return Some(("Java", Some("16 進")));
    }
    // Rails の署名付き Cookie（BAh7...--署名）は -- の前だけ
    let b64 = value.windows(2).position(|w| w == b"--").map_or(value, |i| &value[..i]);
    if b64.len() < MIN_BASE64 {
        return None;
    }
    let decoded = base64_decode(std::str::from_utf8(b64).ok()?)?;
    raw_kind(&decoded).map(|kind| (kind, Some("Base64")))
}

/// デコード済みのバイト列の形式
fn raw_kind(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(&[0xAC, 0xED, 0x00, 0x05]) {
        Some("Java")
    } else if PHP_RE.is_match(b) {
        Some("PHP")
    } else if b.starts_with(&[0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]) {
        Some(".NET BinaryFormatter")
    } else if b.len() > 3 && b[0] == 0x80 && (2..=5).contains(&b[1]) && b.ends_with(b".") {
        Some("Python pickle")
    } else if b.len() > 3 && b.starts_with(&[0x04, 0x08]) && b"{[Io\":".contains(&b[2]) {
        Some("Ruby Marshal")
    } else {
        None
    }
}
