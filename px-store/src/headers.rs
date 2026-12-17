//! HTTP メッセージのヘッド（開始行 + ヘッダ）の文字列から、ヘッダの値を読み取る。

/// ヘッド（ステータス行 / リクエスト行の後のヘッダ）から最初に一致したヘッダの値を返す。
pub fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// 同名のヘッダの値をすべて返す（Set-Cookie など）。
pub(crate) fn header_values<'a>(head: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    head.lines().skip(1).filter_map(move |line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// レスポンスの Content-Type（パラメータを除いた小文字）。
pub fn content_type(res_head: Option<&[u8]>) -> Option<String> {
    let head = String::from_utf8_lossy(res_head?);
    let v = header_value(&head, "content-type")?;
    let mime = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    (!mime.is_empty()).then_some(mime)
}
