//! HTTP メッセージを表示用のテキストにする（Content-Encoding の展開、種類の判定と整形、画像プレビュー、
//! バイナリの hexdump、巨大 Body の切り詰め）。

use std::fmt::Write;
use std::sync::Arc;

use px_store::{decode_content, header_value, truncate_str};

use crate::display_format::hexdump;
use crate::pretty_print::{pretty_json, pretty_markup};
use crate::{graphql, protobuf};

const MAX_TEXT: usize = 512 * 1024;
const MAX_HEX: usize = 64 * 1024;
/// これより大きい Body は整形しない
const MAX_PRETTY_INPUT: usize = 8 * 1024 * 1024;
/// 整形結果の表示上限
const MAX_PRETTY: usize = 2 * 1024 * 1024;

/// 画像プレビュー用のデータ。`uri` は egui の画像キャッシュのキー（拡張子でデコーダが選ばれる）。
pub struct ImagePreview {
    pub uri: String,
    pub bytes: Arc<[u8]>,
    pub mime: &'static str,
    /// SVG 以外は (幅, 高さ)
    pub size: Option<(u32, u32)>,
}

/// 画面表示（別ウィンドウ）用の HTML。
#[derive(Clone)]
pub struct HtmlBody {
    /// Content-Type ヘッダの値（charset を含む）
    pub content_type: String,
    /// Content-Encoding を展開した Body
    pub bytes: Arc<[u8]>,
}

/// Body のハイライト・整形の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    Plain,
    Json,
    Html,
    Xml,
    /// GraphQL のクエリ
    Graphql,
    /// Protobuf をデコードした表示（整形表示のみ）
    Protobuf,
}

/// 整形済みメッセージ。`text` は Raw 表示（ヘッダ + 本文テキスト or hexdump）。
pub struct RenderedMessage {
    pub head: String,
    pub text: String,
    /// `text` / `pretty` で Body の表示が始まるバイト位置（ヘッダと注記の後）
    pub body_start: usize,
    /// Body のハイライト種別。hexdump は Plain
    pub syntax: Syntax,
    /// 整形表示（ヘッダ + 整形した Body）。整形できない・変化しないなら None
    pub pretty: Option<String>,
    /// 整形表示のハイライト種別（GraphQL のリクエスト・Protobuf は Raw と異なる）
    pub pretty_syntax: Syntax,
    pub image: Option<ImagePreview>,
    /// Body が HTML なら画面表示用の Body
    pub html: Option<HtmlBody>,
}

impl RenderedMessage {
    /// ヘッダも Body も無い、メッセージだけの表示（接続エラー等）。
    pub fn plain(text: String) -> Self {
        Self {
            head: String::new(),
            text,
            body_start: 0,
            syntax: Syntax::Plain,
            pretty: None,
            pretty_syntax: Syntax::Plain,
            image: None,
            html: None,
        }
    }

    /// 表示中のテキスト（整形表示か Raw か）のハイライト種別。
    pub fn syntax_for(&self, pretty: bool) -> Syntax {
        if pretty && self.pretty.is_some() { self.pretty_syntax } else { self.syntax }
    }
}

/// `uri_key` は画像キャッシュのキーに使う一意な文字列（例: "12/res"）。
pub fn render_message(head: &[u8], body: &[u8], uri_key: &str) -> RenderedMessage {
    let head_text = String::from_utf8_lossy(head).into_owned();
    let mut text = head_text.clone();
    if body.is_empty() {
        let body_start = text.len();
        return RenderedMessage { head: head_text, body_start, ..RenderedMessage::plain(text) };
    }

    let encoding = header_value(&head_text, "content-encoding").unwrap_or_default().to_ascii_lowercase();
    let (body, note) = match decode_content(&encoding, body) {
        Ok(Some(d)) => {
            let note = format!("[Content-Encoding: {encoding} を展開して表示: {} → {} bytes]\n", body.len(), d.len());
            (std::borrow::Cow::Owned(d), Some(note))
        }
        Ok(None) => (std::borrow::Cow::Borrowed(body), None),
        Err(e) => (std::borrow::Cow::Borrowed(body), Some(format!("[{e}。生データを表示]\n"))),
    };
    if let Some(note) = &note {
        text.push_str(note);
    }

    let content_type = header_value(&head_text, "content-type")
        .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();
    let image = image_preview(&content_type, &body, uri_key);
    let body_start = text.len();
    let protobuf = protobuf::is_protobuf(&content_type);

    if image.as_ref().is_some_and(|i| i.mime != "image/svg+xml") || protobuf || !looks_like_text(&body) {
        hexdump(&mut text, &body[..body.len().min(MAX_HEX)]);
        if body.len() > MAX_HEX {
            let _ = write!(text, "[... {} bytes 省略 ...]", body.len() - MAX_HEX);
        }
        let pretty = protobuf
            .then(|| protobuf::decode_body(&head_text, &content_type, &body[..body.len().min(MAX_PRETTY_INPUT)]))
            .flatten()
            .map(|p| with_head(&text[..body_start], &p));
        return RenderedMessage { head: head_text, body_start, pretty, pretty_syntax: Syntax::Protobuf, image, ..RenderedMessage::plain(text) };
    }

    text.push_str(&String::from_utf8_lossy(&body[..body.len().min(MAX_TEXT)]));
    if body.len() > MAX_TEXT {
        let _ = write!(text, "\n\n[... {} bytes 省略 ...]", body.len() - MAX_TEXT);
    }
    let syntax = detect_syntax(&content_type, &body);
    let utf8 = (body.len() <= MAX_PRETTY_INPUT).then(|| std::str::from_utf8(&body).ok()).flatten();
    // GraphQL のリクエストはクエリと variables を取り出して整形する。それ以外は種類ごとの整形
    let (pretty, pretty_syntax) = match utf8.and_then(|b| graphql::pretty_request(&content_type, b)) {
        Some(g) => (Some(g), Syntax::Graphql),
        None => (utf8.and_then(|b| prettify(syntax, b).filter(|p| p != b)), syntax),
    };
    let pretty = pretty.map(|p| with_head(&text[..body_start], &p));
    let html = (syntax == Syntax::Html).then(|| HtmlBody {
        // 中身から HTML と判定した場合（text/plain など）は text/html として表示する
        content_type: header_value(&head_text, "content-type").filter(|v| v.to_ascii_lowercase().contains("html")).unwrap_or("text/html").to_string(),
        bytes: Arc::from(&*body),
    });
    RenderedMessage { head: head_text, text, body_start, syntax, pretty, pretty_syntax, image, html }
}

/// ヘッダ（と注記）の後に整形した Body を付ける。長すぎる分は省略する。
fn with_head(head: &str, pretty: &str) -> String {
    let mut out = head.to_string();
    out.push_str(truncate_str(pretty, MAX_PRETTY));
    if pretty.len() > MAX_PRETTY {
        let _ = write!(out, "\n\n[... 整形結果の残り {} bytes 省略 ...]", pretty.len() - MAX_PRETTY);
    }
    out
}

/// Content-Type（無ければ先頭バイト）から Body の種類を決める。
fn detect_syntax(content_type: &str, body: &[u8]) -> Syntax {
    if content_type.contains("json") {
        return Syntax::Json;
    }
    if content_type.contains("graphql") {
        return Syntax::Graphql;
    }
    if content_type.contains("html") {
        return Syntax::Html;
    }
    if content_type.contains("xml") {
        return Syntax::Xml;
    }
    if content_type.contains("javascript") || content_type.contains("css") {
        return Syntax::Plain;
    }
    let start = body.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(body.len());
    let head = &body[start..body.len().min(start + 5)];
    match head.first() {
        Some(b'{' | b'[') => Syntax::Json,
        Some(b'<') if head.eq_ignore_ascii_case(b"<?xml") => Syntax::Xml,
        Some(b'<') => Syntax::Html,
        _ => Syntax::Plain,
    }
}

fn prettify(syntax: Syntax, body: &str) -> Option<String> {
    match syntax {
        Syntax::Json => pretty_json(body),
        Syntax::Html => pretty_markup(body, true),
        Syntax::Xml => pretty_markup(body, false),
        Syntax::Graphql => graphql::pretty_query(body),
        Syntax::Plain | Syntax::Protobuf => None,
    }
}

/// Content-Type とマジックバイトから画像を判定する。
fn image_preview(content_type: &str, body: &[u8], uri_key: &str) -> Option<ImagePreview> {
    let sniffed = image::guess_format(body).ok().and_then(|f| match f {
        image::ImageFormat::Png => Some(("png", "image/png")),
        image::ImageFormat::Jpeg => Some(("jpg", "image/jpeg")),
        image::ImageFormat::Gif => Some(("gif", "image/gif")),
        image::ImageFormat::WebP => Some(("webp", "image/webp")),
        image::ImageFormat::Bmp => Some(("bmp", "image/bmp")),
        image::ImageFormat::Ico => Some(("ico", "image/x-icon")),
        _ => None,
    });
    let (ext, mime) = match sniffed {
        Some(s) => s,
        None if content_type == "image/svg+xml" || (content_type.is_empty() && looks_like_svg(body)) => {
            ("svg", "image/svg+xml")
        }
        None => return None,
    };
    let size = (ext != "svg")
        .then(|| image::ImageReader::new(std::io::Cursor::new(body)).with_guessed_format().ok()?.into_dimensions().ok())
        .flatten();
    Some(ImagePreview { uri: format!("bytes://pxproxy/{uri_key}.{ext}"), bytes: Arc::from(body), mime, size })
}

fn looks_like_svg(body: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&body[..body.len().min(512)]).to_ascii_lowercase();
    head.contains("<svg")
}

fn looks_like_text(body: &[u8]) -> bool {
    let sample = &body[..body.len().min(4096)];
    match std::str::from_utf8(sample) {
        Ok(s) => !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        // サンプル末尾でマルチバイト文字が切れただけなら text とみなす
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 >= sample.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    #[test]
    fn gzip_body_is_expanded() {
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", &gzip("こんにちは".as_bytes()), "t");
        assert!(r.text.ends_with("こんにちは"), "{}", r.text);
    }

    #[test]
    fn brotli_and_stacked_encodings() {
        let r = render_message(b"HTTP/1.1 200 OK\r\ncontent-encoding: br\r\n\r\n", &brotli(b"{\"a\":1}"), "t");
        assert!(r.text.ends_with("{\"a\":1}"), "{}", r.text);
        // gzip → br の順に適用されたもの
        let both = brotli(&gzip(b"hello"));
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\n\r\n", &both, "t");
        assert!(r.text.ends_with("hello"), "{}", r.text);
    }

    #[test]
    fn unknown_encoding_is_reported() {
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\n\r\n", b"xyz", "t");
        assert!(r.text.contains("compress は未対応"), "{}", r.text);
    }

    #[test]
    fn png_is_previewed() {
        let mut png = Vec::new();
        image::RgbaImage::new(3, 2)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        // Content-Type が無くてもマジックバイトで判定する
        let r = render_message(b"HTTP/1.1 200 OK\r\n\r\n", &png, "7/res");
        let img = r.image.expect("image preview");
        assert_eq!((img.mime, img.size, img.uri.as_str()), ("image/png", Some((3, 2)), "bytes://pxproxy/7/res.png"));
        assert!(r.text.contains("00000000  89 50 4e 47"), "raw view is hexdump");
    }

    #[test]
    fn svg_is_previewed_and_shown_as_text() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>";
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n", svg, "1/res");
        assert_eq!(r.image.unwrap().mime, "image/svg+xml");
        assert!(r.text.ends_with("<svg xmlns=\"http://www.w3.org/2000/svg\"/>"));
    }

    #[test]
    fn pretty_view_keeps_head_and_detects_syntax() {
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", b"{\"a\":1}", "t");
        assert_eq!(r.syntax, Syntax::Json);
        assert_eq!(&r.text[r.body_start..], "{\"a\":1}");
        let pretty = r.pretty.unwrap();
        assert_eq!(&pretty[..r.body_start], &r.text[..r.body_start]);
        assert_eq!(&pretty[r.body_start..], "{\n  \"a\": 1\n}");
        // Content-Type が無くても先頭で判定する
        let r = render_message(b"HTTP/1.1 200 OK\r\n\r\n", b"  <?xml version=\"1.0\"?><a><b/></a>", "t");
        assert_eq!((r.syntax, r.pretty.is_some()), (Syntax::Xml, true));
        // 既に整形済みなら整形表示は出さない
        let r = render_message(b"HTTP/1.1 200 OK\r\n\r\n", b"[]", "t");
        assert!(r.pretty.is_none());
    }

    #[test]
    fn graphql_request_is_shown_as_query() {
        let body = br#"{"query":"{ me { id } }","variables":{"a":1}}"#;
        let r = render_message(b"POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\n\r\n", body, "t");
        assert_eq!((r.syntax, r.pretty_syntax), (Syntax::Json, Syntax::Graphql));
        assert_eq!(&r.pretty.as_ref().unwrap()[r.body_start..], "{\n  me {\n    id\n  }\n}\n\n# variables\n{\n  \"a\": 1\n}");
        assert_eq!((r.syntax_for(true), r.syntax_for(false)), (Syntax::Graphql, Syntax::Json));
        // 普通の JSON はこれまでどおり
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", br#"{"data":{"me":1}}"#, "t");
        assert_eq!(r.pretty_syntax, Syntax::Json);
    }

    #[test]
    fn protobuf_is_decoded_in_pretty_view() {
        let body = [0x08, 0x96, 0x01, 0x12, 0x02, b'h', b'i'];
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\n\r\n", &body, "t");
        assert!(r.text.contains("00000000  08 96 01 12"), "Raw は hexdump: {}", r.text);
        assert_eq!(&r.pretty.as_ref().unwrap()[r.body_start..], "1: 150\n2: \"hi\"\n");
        assert_eq!(r.syntax_for(true), Syntax::Protobuf);
        // デコードできなければ整形表示は出さない
        let r = render_message(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\n\r\n", &[0x08], "t");
        assert!(r.pretty.is_none());
    }

    #[test]
    fn binary_is_hexdumped() {
        let r = render_message(b"HTTP/1.1 200 OK\r\n\r\n", &[0, 1, 2, 0xff], "t");
        assert!(r.text.contains("00000000  00 01 02 ff"), "{}", r.text);
        assert!(r.image.is_none());
    }
}
