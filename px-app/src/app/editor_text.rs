//! HTTP メッセージとエディタの間の変換。ヘッダだけ LF に揃え、本文のバイト列は保つ。

use std::borrow::Cow;

pub(super) fn to_editor_text<'a>(head: &[u8], body: impl Into<Cow<'a, [u8]>>) -> (String, Option<Vec<u8>>) {
    let mut text = String::from_utf8_lossy(head).replace("\r\n", "\n");
    let body = body.into();
    match std::str::from_utf8(&body) {
        Ok(content) => {
            text.push_str(content);
            (text, None)
        }
        Err(_) => (text, Some(body.into_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_header_line_endings_are_normalized() {
        let (text, binary) = to_editor_text(b"POST / HTTP/1.1\r\n\r\n", &b"a\r\nb"[..]);
        assert_eq!(text, "POST / HTTP/1.1\n\na\r\nb");
        assert!(binary.is_none());
        let bytes = vec![0xff, 0, 13, 10];
        let (text, binary) = to_editor_text(b"A\r\n\r\n", bytes.clone());
        assert_eq!(text, "A\n\n");
        assert_eq!(binary, Some(bytes));
    }

}
