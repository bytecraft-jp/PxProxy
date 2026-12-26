//! エンコード / デコード（Base64・URL・HTML エンティティ・HTML 数値文字参照（16進）・Unicode エスケープ・JWT）。

pub use px_store::codec::{base64_decode, base64_encode, url_decode, url_encode};

use std::fmt::Write;
use crate::pretty_print;

/// 変換結果。UTF-8 として読めないものは Binary。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Text(String),
    Binary(usize),
}

impl Output {
    fn from_bytes(bytes: Vec<u8>) -> Self {
        String::from_utf8(bytes).map_or_else(|e| Self::Binary(e.as_bytes().len()), Self::Text)
    }
}

impl std::fmt::Display for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(s) => f.write_str(s),
            Self::Binary(len) => write!(f, "[バイナリ {len} bytes]"),
        }
    }
}

/// 各方式でデコードした結果。その方式で解釈できない・変化しないものは None。
pub fn decode_all(input: &str) -> Vec<(&'static str, Option<Output>)> {
    let changed = |o: Output| (o != Output::Text(input.to_string())).then_some(o);
    vec![
        ("URL", (input.contains(['%', '+'])).then(|| Output::from_bytes(url_decode(input.as_bytes()))).and_then(changed)),
        ("Base64", base64_decode(input).map(Output::from_bytes)),
        ("HTML エンティティ", input.contains('&').then(|| Output::Text(html_decode(input))).and_then(changed)),
        ("Unicode エスケープ", input.contains('\\').then(|| unicode_unescape(input)).flatten().map(Output::Text).and_then(changed)),
        ("JWT", jwt_decode(input).map(Output::Text)),
    ]
}

pub fn encode_all(input: &str) -> Vec<(&'static str, String)> {
    vec![
        ("URL", url_encode(input.as_bytes(), false)),
        ("URL（全文字）", url_encode(input.as_bytes(), true)),
        ("Base64", base64_encode(input.as_bytes(), false)),
        ("Base64URL", base64_encode(input.as_bytes(), true)),
        ("HTML エンティティ", html_encode(input)),
        ("HTML 数値文字参照（16進）", html_hex_encode(input)),
        ("Unicode エスケープ", unicode_escape(input)),
    ]
}

// ---- HTML -----------------------------------------------------------------

const NAMED_ENTITIES: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("nbsp", '\u{a0}'),
    ("copy", '©'),
    ("reg", '®'),
    ("yen", '¥'),
    ("times", '×'),
    ("divide", '÷'),
    ("hellip", '…'),
    ("ndash", '–'),
    ("mdash", '—'),
    ("laquo", '«'),
    ("raquo", '»'),
];

/// `&name;` `&#NN;` `&#xHH;` を戻す。知らない名前はそのまま残す。
pub fn html_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let decoded = rest[1..].find(';').filter(|&e| e <= 10).and_then(|e| {
            let name = &rest[1..1 + e];
            let c = if let Some(num) = name.strip_prefix('#') {
                let n = match num.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => num.parse().ok()?,
                };
                char::from_u32(n)?
            } else {
                NAMED_ENTITIES.iter().find(|(n, _)| *n == name)?.1
            };
            Some((c, e + 2))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn html_hex_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 6);
    for c in s.chars() {
        write!(out, "&#x{:x};", c as u32).unwrap();
    }
    out
}

// ---- Hex ------------------------------------------------------------------

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// 空白・`:`・`-` 区切りや `0x` / `\x` 接頭辞を許す。
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let digits: Vec<u8> = s
        .replace("\\x", "")
        .bytes()
        .filter(|b| !(b.is_ascii_whitespace() || matches!(b, b':' | b'-')))
        .collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    digits.chunks(2).map(|p| Some(hex_val(p[0])? << 4 | hex_val(p[1])?)).collect()
}

// ---- Unicode エスケープ ----------------------------------------------------

/// JavaScript / JSON 形式のエスケープ（`\uXXXX`、`\u{...}`、`\xHH`、`\n` 等）を戻す。
pub fn unicode_unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    // 上位サロゲートを持ち越す
    let mut high: Option<u32> = None;
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let code = match chars.next() {
            Some('u') if chars.peek() == Some(&'{') => {
                chars.next();
                let hex: String = chars.by_ref().take_while(|&c| c != '}').collect();
                u32::from_str_radix(&hex, 16).ok()?
            }
            Some('u') => u32::from_str_radix(&chars.by_ref().take(4).collect::<String>(), 16).ok()?,
            Some('x') => u32::from_str_radix(&chars.by_ref().take(2).collect::<String>(), 16).ok()?,
            Some('n') => '\n' as u32,
            Some('r') => '\r' as u32,
            Some('t') => '\t' as u32,
            Some('0') => 0,
            Some(other) => other as u32,
            None => '\\' as u32,
        };
        match (high.take(), code) {
            (None, 0xD800..=0xDBFF) => high = Some(code),
            (Some(h), 0xDC00..=0xDFFF) => out.push(char::from_u32(0x10000 + ((h - 0xD800) << 10) + (code - 0xDC00))?),
            (Some(_), _) => return None,
            (None, _) => out.push(char::from_u32(code)?),
        }
    }
    high.is_none().then_some(out)
}

/// ASCII を含む全ての文字を UTF-16 のコード単位ごとにエスケープする。
pub fn unicode_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 6);
    for u in s.encode_utf16() {
        write!(out, "\\u{u:04x}").unwrap();
    }
    out
}

// ---- JWT ------------------------------------------------------------------

/// `header.payload.signature` のヘッダとペイロードを整形して返す。
pub fn jwt_decode(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let json = |p: &str| {
        let text = String::from_utf8(base64_decode(p)?).ok()?;
        text.trim_start().starts_with('{').then(|| pretty_print::pretty_json(&text).unwrap_or(text))
    };
    let (header, payload) = (json(parts[0])?, json(parts[1])?);
    Some(format!("// header\n{header}\n// payload\n{payload}\n// signature: {} bytes", base64_decode(parts[2]).map_or(0, |b| b.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_codec_rows() {
        assert!(encode_all("1").iter().all(|(name, _)| *name != "Hex"));
        assert!(decode_all("31").iter().all(|(name, _)| *name != "Hex"));
        assert_eq!(Output::from_bytes(vec![0xff]).to_string(), "[バイナリ 1 bytes]");
    }

    #[test]
    fn html_codec() {
        assert_eq!(html_decode("&lt;a&gt; &amp;amp; &#39;&#x3042;&unknown; & x"), "<a> &amp; 'あ&unknown; & x");
        assert_eq!(html_encode("<a href=\"x\">'&"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
    }

    #[test]
    fn hex_and_unicode() {
        assert_eq!(hex_decode("0x48 65:6c-6c 6f").unwrap(), b"Hello");
        assert_eq!(hex_decode("\\x41\\x42").unwrap(), b"AB");
        assert!(hex_decode("abc").is_none());
        assert_eq!(unicode_unescape(r"\u3042\ud83d\ude00\x41\n\u{1F600}").unwrap(), "\u{3042}\u{1F600}A\n\u{1F600}");
        assert!(unicode_unescape(r"\ud83d").is_none(), "lone surrogate");
        let sample = "1 Aあ😀";
        assert_eq!(unicode_escape(sample), r"\u0031\u0020\u0041\u3042\ud83d\ude00");
        assert_eq!(unicode_unescape(&unicode_escape(sample)).as_deref(), Some(sample));
        assert_eq!(html_hex_encode(sample), "&#x31;&#x20;&#x41;&#x3042;&#x1f600;");
        assert_eq!(html_decode(&html_hex_encode(sample)), sample);
    }

    #[test]
    fn decode_all_skips_inapplicable() {
        let rows = decode_all("plain text");
        assert!(rows.iter().all(|(_, o)| o.is_none()), "{rows:?}");
        let jwt = format!("{}.{}.sig", base64_encode(br#"{"alg":"HS256"}"#, true), base64_encode(br#"{"sub":"1"}"#, true));
        let rows = decode_all(&jwt);
        let out = rows.iter().find(|(n, _)| *n == "JWT").unwrap().1.clone().unwrap();
        assert!(out.to_string().contains("\"alg\": \"HS256\"") && out.to_string().contains("\"sub\": \"1\""), "{out}");
    }
}
