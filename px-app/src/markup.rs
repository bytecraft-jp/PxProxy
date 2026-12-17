//! HTML / XML をタグの単位に分ける。整形（`pretty_print`）・ハイライト・画面ツリーのフォームの読み取りで共用する。

const VOID_ELEMENTS: &[&str] =
    &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"];
/// 中身をタグとして解釈しない要素
pub(crate) const RAW_TEXT_ELEMENTS: &[&str] = &["script", "style", "textarea", "pre"];

#[derive(Clone, Copy)]
pub(crate) enum MarkupToken<'a> {
    Text(&'a str),
    /// コメント・DOCTYPE・処理命令・CDATA
    Other(&'a str),
    /// `empty` は void 要素か `/>` で閉じたもの
    Open { name: &'a str, raw: &'a str, empty: bool },
    Close { name: &'a str, raw: &'a str },
    /// script / style 等の中身
    RawText(&'a str),
}

pub(crate) fn tokenize_markup(src: &str, html: bool) -> Vec<MarkupToken<'_>> {
    let mut tokens = Vec::new();
    let mut text_start = 0;
    let mut i = 0;
    while i < src.len() {
        if src.as_bytes()[i] != b'<' {
            i += 1;
            continue;
        }
        let Some((token, end)) = markup_tag_at(src, i, html) else {
            i += 1;
            continue;
        };
        if text_start < i {
            tokens.push(MarkupToken::Text(&src[text_start..i]));
        }
        tokens.push(token);
        i = end;
        if let MarkupToken::Open { name, empty: false, .. } = token
            && html
            && RAW_TEXT_ELEMENTS.iter().any(|r| r.eq_ignore_ascii_case(name))
        {
            let close = find_ascii_ci(&src.as_bytes()[end..], format!("</{name}").as_bytes()).map_or(src.len(), |p| end + p);
            tokens.push(MarkupToken::RawText(&src[end..close]));
            i = close;
        }
        text_start = i;
    }
    if text_start < src.len() {
        tokens.push(MarkupToken::Text(&src[text_start..]));
    }
    tokens
}

/// `src[i]` が `<` のとき、そこから始まるタグ等を読む。タグでなければ None（`<` は文字として扱う）。
fn markup_tag_at(src: &str, i: usize, html: bool) -> Option<(MarkupToken<'_>, usize)> {
    let rest = &src[i..];
    let until = |open: usize, close: &str| rest[open..].find(close).map_or(src.len(), |p| i + open + p + close.len());
    if rest.starts_with("<!--") {
        let end = until(4, "-->");
        return Some((MarkupToken::Other(&src[i..end]), end));
    }
    if rest.starts_with("<![CDATA[") {
        let end = until(9, "]]>");
        return Some((MarkupToken::Other(&src[i..end]), end));
    }
    if rest.starts_with("<!") || rest.starts_with("<?") {
        let end = until(2, ">");
        return Some((MarkupToken::Other(&src[i..end]), end));
    }
    let closing = rest.starts_with("</");
    let name_start = i + if closing { 2 } else { 1 };
    if !src.as_bytes().get(name_start)?.is_ascii_alphabetic() {
        return None;
    }
    let end = tag_end(src.as_bytes(), name_start)?;
    let name_end = src[name_start..end]
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .map_or(end, |p| name_start + p);
    let name = &src[name_start..name_end];
    let raw = &src[i..end];
    let token = if closing {
        MarkupToken::Close { name, raw }
    } else {
        let empty = raw.ends_with("/>") || (html && VOID_ELEMENTS.iter().any(|v| v.eq_ignore_ascii_case(name)));
        MarkupToken::Open { name, raw, empty }
    };
    Some((token, end))
}

/// タグを閉じる `>` の次の位置。属性値の引用符の中の `>` は飛ばす。閉じていなければ None。
pub(crate) fn tag_end(b: &[u8], from: usize) -> Option<usize> {
    let mut quote = None;
    let mut j = from;
    loop {
        match (quote, *b.get(j)?) {
            (None, q @ (b'"' | b'\'')) => quote = Some(q),
            (Some(q), c) if c == q => quote = None,
            (None, b'>') => return Some(j + 1),
            _ => {}
        }
        j += 1;
    }
}

/// ASCII の大文字小文字を無視して `needle` を探す。
pub(crate) fn find_ascii_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
}
