//! リクエストの中の、値を差し替えられる位置（Query・Cookie・form・JSON）の列挙と差し替え。
//! 1 か所だけを書き換え、他の部分は 1 バイトも変えない。

use std::collections::BTreeSet;
use std::ops::Range;

use px_store::codec::{url_decode, url_encode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Location {
    Query,
    Cookie,
    Form,
    Json,
}

impl Location {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Query => "Query",
            Self::Cookie => "Cookie",
            Self::Form => "form",
            Self::Json => "JSON",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Point {
    pub(super) location: Location,
    /// パラメータ名。JSON は `items[].price` のようなパス
    pub(super) name: String,
    /// デコードした元の値
    pub(super) value: String,
    /// JSON の数値・true / false（引用符で囲まれていない）
    pub(super) literal: bool,
    /// 値の範囲。Query・Cookie は Head、form・JSON は Body の中
    span: Range<usize>,
}

/// 差し替える値。
#[derive(Debug, Clone, Copy)]
pub(super) enum Value<'a> {
    /// 位置に合わせてエンコードする（JSON では文字列にする）
    Text(&'a str),
    /// そのまま書き込む（JSON では数値などのリテラル）
    Raw(&'a str),
}

impl Point {
    pub(super) fn is_bool(&self) -> bool {
        self.literal && matches!(self.value.as_str(), "true" | "false")
    }

    /// 元の値と同じ型で書き込む（JSON の数値は数値のまま）。
    pub(super) fn same_type<'a>(&self, value: &'a str) -> Value<'a> {
        if self.literal { Value::Raw(value) } else { Value::Text(value) }
    }

    /// この位置だけを差し替えた (Head, Body)。
    pub(super) fn replace(&self, head: &[u8], body: &[u8], value: Value<'_>) -> (Vec<u8>, Vec<u8>) {
        let new = match (value, self.location) {
            (Value::Raw(v), _) => v.to_string(),
            (Value::Text(v), Location::Query | Location::Form) => url_encode(v.as_bytes(), false),
            // 区切りと改行だけを変え、別の Cookie・ヘッダを作らない
            (Value::Text(v), Location::Cookie) => v.replace(';', "%3B").replace('\r', "%0D").replace('\n', "%0A"),
            (Value::Text(v), Location::Json) => serde_json::to_string(v).unwrap_or_default(),
        };
        let (mut head, mut body) = (head.to_vec(), body.to_vec());
        let part = if matches!(self.location, Location::Query | Location::Cookie) { &mut head } else { &mut body };
        part.splice(self.span.clone(), new.into_bytes());
        (head, body)
    }
}

/// 値を差し替えられる位置を、Query → Cookie → Body の順に返す。
/// 同じ場所・同じ名前のもの（配列の要素の同じキーを含む）は最初の 1 つだけ。
pub(super) fn points(head: &[u8], body: &[u8]) -> Vec<Point> {
    let mut out = Vec::new();
    let line_end = head.iter().position(|b| *b == b'\n').map_or(head.len(), |i| i + 1);
    if let Some(start) = head[..line_end].iter().position(|b| *b == b' ').map(|i| i + 1) {
        let end = head[start..line_end].iter().position(|b| matches!(b, b' ' | b'\r' | b'\n')).map_or(line_end, |i| start + i);
        if let Some(q) = head[start..end].iter().position(|b| *b == b'?') {
            pairs(head, start + q + 1..end, b'&', Location::Query, &mut out);
        }
    }
    let mut at = line_end;
    for line in head[line_end..].split_inclusive(|b| *b == b'\n') {
        if line.len() > 7 && line[..7].eq_ignore_ascii_case(b"cookie:") {
            pairs(head, at + 7..at + line.trim_ascii_end().len(), b';', Location::Cookie, &mut out);
        }
        at += line.len();
    }
    let text = String::from_utf8_lossy(head);
    let content_type = px_store::header_value(&text, "content-type").unwrap_or_default().to_ascii_lowercase();
    if content_type.contains("x-www-form-urlencoded") {
        pairs(body, 0..body.trim_ascii_end().len(), b'&', Location::Form, &mut out);
    } else if content_type.contains("json") && serde_json::from_slice::<serde_json::Value>(body).is_ok() {
        json(body, &mut 0, "", &mut out);
    }
    let mut seen = BTreeSet::new();
    out.retain(|p| seen.insert((p.location, p.name.clone())));
    out
}

/// `a=1&b=2`・`a=1; b=2` の形の値。`=` の無いものは対象外。
fn pairs(data: &[u8], range: Range<usize>, separator: u8, location: Location, out: &mut Vec<Point>) {
    let mut at = range.start;
    for pair in data[range].split(|b| *b == separator) {
        if let Some(eq) = pair.iter().position(|b| *b == b'=') {
            let decode = |s: &[u8]| {
                let raw = if location == Location::Cookie { s.to_vec() } else { url_decode(s) };
                String::from_utf8_lossy(&raw).trim().to_string()
            };
            let name = decode(&pair[..eq]);
            if !name.is_empty() {
                out.push(Point { location, name, value: decode(&pair[eq + 1..]), literal: false, span: at + eq + 1..at + pair.len() });
            }
        }
        at += pair.len() + 1;
    }
}

/// JSON の葉（文字列・数値・true / false）の位置を集める。正しい JSON であることは呼び出し側で確かめておく。
fn json(s: &[u8], i: &mut usize, path: &str, out: &mut Vec<Point>) {
    let skip = |i: &mut usize| while s.get(*i).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b',' | b':')) { *i += 1 };
    skip(i);
    let start = *i;
    let mut leaf = |value: String, literal: bool, end: usize| {
        let name = if path.is_empty() { "(本文)" } else { path };
        out.push(Point { location: Location::Json, name: name.into(), value, literal, span: start..end });
    };
    match s.get(*i) {
        Some(b'{') => {
            *i += 1;
            loop {
                skip(i);
                if s.get(*i) != Some(&b'"') {
                    break;
                }
                let key = json_string(s, i);
                json(s, i, &if path.is_empty() { key } else { format!("{path}.{key}") }, out);
            }
            *i += 1;
        }
        Some(b'[') => {
            *i += 1;
            loop {
                skip(i);
                if s.get(*i).is_none_or(|b| *b == b']') {
                    break;
                }
                json(s, i, &format!("{path}[]"), out);
            }
            *i += 1;
        }
        Some(b'"') => {
            let value = json_string(s, i);
            leaf(value, false, *i);
        }
        Some(_) => {
            while s.get(*i).is_some_and(|b| !b.is_ascii_whitespace() && !matches!(b, b',' | b']' | b'}')) {
                *i += 1;
            }
            let value = String::from_utf8_lossy(&s[start..*i]).into_owned();
            if value != "null" {
                leaf(value, true, *i);
            }
        }
        None => {}
    }
}

/// `"` から始まる文字列を読み、デコードした値を返す。
fn json_string(s: &[u8], i: &mut usize) -> String {
    let start = *i;
    *i += 1;
    while let Some(b) = s.get(*i) {
        match b {
            b'\\' => *i += 2,
            b'"' => break,
            _ => *i += 1,
        }
    }
    *i = (*i + 1).min(s.len());
    serde_json::from_slice(&s[start..*i]).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"POST /x?id=5&q=a%20b&id=6&flag HTTP/1.1\r\nHost: a\r\nCookie: id=7; sid=s=1\r\nContent-Type: application/json\r\n\r\n";
    const BODY: &[u8] = r#"{ "id": 8, "items": [ {"price":100,"name":"り\"んご"}, {"price":200} ], "ok" : true, "none": null }"#.as_bytes();

    #[test]
    fn every_place_is_listed_once() {
        let list: Vec<_> = points(HEAD, BODY).into_iter().map(|p| (p.location.label(), p.name, p.value, p.literal)).collect();
        let p = |l, n: &str, v: &str, b| (l, n.to_string(), v.to_string(), b);
        assert_eq!(list, [
            p("Query", "id", "5", false),
            p("Query", "q", "a b", false),
            p("Cookie", "id", "7", false),
            p("Cookie", "sid", "s=1", false),
            p("JSON", "id", "8", true),
            p("JSON", "items[].price", "100", true),
            p("JSON", "items[].name", "り\"んご", false),
            p("JSON", "ok", "true", true),
        ]);
        assert!(points(b"GET / HTTP/1.1\r\n\r\n", b"").is_empty());
        assert!(points(b"", b"").is_empty());
        assert!(points(b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n", b"{broken").is_empty());
    }

    #[test]
    fn only_the_chosen_place_changes() {
        let all = points(HEAD, BODY);
        let replaced = |i: usize, v| {
            let (h, b) = all[i].replace(HEAD, BODY, v);
            (String::from_utf8(h).unwrap(), String::from_utf8(b).unwrap())
        };
        let (head, body) = (String::from_utf8(HEAD.to_vec()).unwrap(), String::from_utf8(BODY.to_vec()).unwrap());
        assert_eq!(replaced(0, Value::Text("<")), (head.replace("?id=5", "?id=%3C"), body.clone()), "同じ名前の Cookie・JSON は変えない");
        assert_eq!(replaced(1, Value::Raw("%C0%BC")), (head.replace("a%20b", "%C0%BC"), body.clone()));
        assert_eq!(replaced(2, Value::Text("1;x\r\n")), (head.replace("id=7", "id=1%3Bx%0D%0A"), body.clone()));
        assert_eq!(replaced(5, Value::Raw("-1")), (head.clone(), body.replace("100", "-1")));
        assert_eq!(replaced(5, Value::Text("a\"")), (head.clone(), body.replace("100", r#""a\"""#)));
        assert_eq!(replaced(6, Value::Text("x")), (head, body.replace(r#""り\"んご""#, r#""x""#)));
    }
}
