//! JSON / HTML / XML の整形（インデントの付け直し）。

use crate::markup::{MarkupToken, tokenize_markup};

/// 子がこの長さ以下のテキストだけなら 1 行にまとめる
const INLINE_TEXT_MAX: usize = 120;

/// JSON をインデントし直す。値は一切解釈せず空白だけを入れ替えるので、数値の桁やキー順はそのまま。
/// 改行区切りで複数の値が並ぶもの（NDJSON）も扱う。JSON でなければ None。
pub(crate) fn pretty_json(src: &str) -> Option<String> {
    let b = src.trim().as_bytes();
    if !matches!(b.first(), Some(b'{' | b'[')) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() + b.len() / 2);
    let mut stack = Vec::new();
    let newline = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.extend(std::iter::repeat_n(b' ', depth * 2));
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        match c {
            b'"' => {
                let start = i - 1;
                let mut escaped = false;
                loop {
                    let &d = b.get(i)?;
                    i += 1;
                    if escaped {
                        escaped = false;
                    } else if d == b'\\' {
                        escaped = true;
                    } else if d == b'"' {
                        break;
                    }
                }
                out.extend_from_slice(&b[start..i]);
            }
            b'{' | b'[' => {
                if stack.is_empty() && !out.is_empty() {
                    out.push(b'\n');
                }
                let close = if c == b'{' { b'}' } else { b']' };
                let next = i + b[i..].iter().take_while(|b| b.is_ascii_whitespace()).count();
                if b.get(next) == Some(&close) {
                    out.extend_from_slice(&[c, close]);
                    i = next + 1;
                    continue;
                }
                stack.push(close);
                out.push(c);
                newline(&mut out, stack.len());
            }
            b'}' | b']' => {
                if stack.pop() != Some(c) {
                    return None;
                }
                newline(&mut out, stack.len());
                out.push(c);
            }
            b',' if !stack.is_empty() => {
                out.push(c);
                newline(&mut out, stack.len());
            }
            b':' if !stack.is_empty() => out.extend_from_slice(b": "),
            c if c.is_ascii_whitespace() => {}
            _ if !stack.is_empty() => out.push(c),
            _ => return None,
        }
    }
    if !stack.is_empty() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// HTML / XML を 1 タグ 1 行でインデントする。閲覧用なので、閉じタグの省略などは厳密に扱わない。
pub(crate) fn pretty_markup(src: &str, html: bool) -> Option<String> {
    let tokens = tokenize_markup(src, html);
    if !tokens.iter().any(|t| matches!(t, MarkupToken::Open { .. } | MarkupToken::Close { .. })) {
        return None;
    }
    let same = |a: &str, b: &str| if html { a.eq_ignore_ascii_case(b) } else { a == b };
    let short = |t: &str| !t.trim().contains('\n') && t.trim().len() <= INLINE_TEXT_MAX;
    let mut out = String::with_capacity(src.len() * 3 / 2);
    let mut line = |depth: usize, s: &str| {
        if !out.is_empty() {
            out.push('\n');
        }
        for _ in 0..depth {
            out.push_str("  ");
        }
        out.push_str(s);
    };
    let mut depth = 0usize;
    let mut k = 0;
    while k < tokens.len() {
        match tokens[k] {
            MarkupToken::Text(t) => t.lines().map(str::trim).filter(|l| !l.is_empty()).for_each(|l| line(depth, l)),
            MarkupToken::RawText(t) => t.trim().lines().for_each(|l| line(depth, l.trim_end())),
            MarkupToken::Other(s) => line(depth, s.trim()),
            MarkupToken::Open { raw, empty: true, .. } => line(depth, raw),
            MarkupToken::Open { name, raw, empty: false } => match (tokens.get(k + 1), tokens.get(k + 2)) {
                // 空要素や短いテキストだけの要素は 1 行にまとめる
                (Some(MarkupToken::Close { name: n, raw: close }), _) if same(n, name) => {
                    line(depth, &format!("{raw}{close}"));
                    k += 1;
                }
                (
                    Some(MarkupToken::Text(t) | MarkupToken::RawText(t)),
                    Some(MarkupToken::Close { name: n, raw: close }),
                ) if same(n, name) && short(t) => {
                    line(depth, &format!("{raw}{}{close}", t.trim()));
                    k += 2;
                }
                _ => {
                    line(depth, raw);
                    depth += 1;
                }
            },
            MarkupToken::Close { raw, .. } => {
                depth = depth.saturating_sub(1);
                line(depth, raw);
            }
        }
        k += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_prettified_without_touching_values() {
        let src = r#"{"a":[1,2.50,{}],"b\"":"x, y: {z}","c":{"d":null}}"#;
        let p = pretty_json(src).unwrap();
        assert_eq!(
            p,
            "{\n  \"a\": [\n    1,\n    2.50,\n    {}\n  ],\n  \"b\\\"\": \"x, y: {z}\",\n  \"c\": {\n    \"d\": null\n  }\n}"
        );
        assert_eq!(pretty_json("{\"a\":1}\n{\"b\":2}").unwrap(), "{\n  \"a\": 1\n}\n{\n  \"b\": 2\n}");
        assert!(pretty_json("{\"a\":1").is_none(), "unbalanced");
        assert!(pretty_json("[1]]").is_none());
        assert!(pretty_json("{\"a\":\"x}").is_none(), "unterminated string");
        assert!(pretty_json("callback({})").is_none());
    }

    #[test]
    fn html_is_indented() {
        let src = "<!DOCTYPE html><html><head><meta charset=utf-8><title>t</title>\
                   <script>if (a<b) { x(\"</div>\") }</script></head>\
                   <body><div class=\"a>b\"><p>hi</p><br><img src=x /></div></body></html>";
        let p = pretty_markup(src, true).unwrap();
        let want = "<!DOCTYPE html>\n<html>\n  <head>\n    <meta charset=utf-8>\n    <title>t</title>\n    \
                    <script>if (a<b) { x(\"</div>\") }</script>\n  </head>\n  <body>\n    <div class=\"a>b\">\n      \
                    <p>hi</p>\n      <br>\n      <img src=x />\n    </div>\n  </body>\n</html>";
        assert_eq!(p, want);
        assert!(pretty_markup("a < b", true).is_none());
    }
}
