//! 各クレートで使う小さな変換（Base64・URL デコード・オリジンの表記）。

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `url` なら Base64URL（パディングなし）、そうでなければ標準の Base64。
pub fn base64_encode(data: &[u8], url: bool) -> String {
    let table = if url { B64URL } else { B64 };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for k in 0..=chunk.len() {
            out.push(table[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
        if !url {
            out.extend(std::iter::repeat_n('=', 3 - chunk.len()));
        }
    }
    out
}

/// 標準・URL セーフのどちらのアルファベットも受け付ける。空白は無視し、末尾の `=` は省略可。
/// 空・不正な文字・長さが合わないものは None。
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let chars: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let body = chars.strip_suffix(b"==").or_else(|| chars.strip_suffix(b"=")).unwrap_or(&chars);
    if body.is_empty() || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in body {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// `%XX` と `+`（空白）を戻す。不正な `%` はそのまま残す。
pub fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' if i + 2 < s.len() => match (hex_val(s[i + 1]), hex_val(s[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// `all` が false なら RFC 3986 の非予約文字以外を、true なら全バイトを `%XX` にする。
pub fn url_encode(s: &[u8], all: bool) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s {
        if !all && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Host ヘッダの形の `example.com`・`[::1]:8080`（`scheme` の既定のポートは省く）。
pub fn authority(scheme: &str, host: &str, port: u16) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    if port == default_port { host } else { format!("{host}:{port}") }
}

/// `https://example.com`・`http://[::1]:8080` のような表記（既定のポートは省く）。
pub fn origin(scheme: &str, host: &str, port: u16) -> String {
    format!("{scheme}://{}", authority(scheme, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip_and_lenient_decode() {
        for data in [&b"a"[..], b"ab", b"abc", b"\x00\xff\x10binary"] {
            assert_eq!(base64_decode(&base64_encode(data, false)).unwrap(), data);
            assert_eq!(base64_decode(&base64_encode(data, true)).unwrap(), data);
        }
        assert_eq!(base64_encode(b"", false), "");
        assert_eq!(base64_encode(b"fo", false), "Zm8=");
        assert_eq!(base64_encode(b"\xfb\xff", true), "-_8");
        assert_eq!(base64_decode("Zm9v\nYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("Zm8").unwrap(), b"fo", "padding is optional");
        assert!(base64_decode("").is_none());
        assert!(base64_decode("hello").is_none(), "length % 4 == 1");
        assert!(base64_decode("a=bc").is_none());
    }

    #[test]
    fn url_codec() {
        assert_eq!(url_encode("a b/あ~".as_bytes(), false), "a%20b%2F%E3%81%82~");
        assert_eq!(url_encode(b"ab", true), "%61%62");
        assert_eq!(url_decode(b"a%20b+c%e3%81%82%zz%"), "a b cあ%zz%".as_bytes());
        assert_eq!(url_decode(b"%4"), b"%4");
    }

    #[test]
    fn origins() {
        assert_eq!(authority("http", "example.com", 80), "example.com");
        assert_eq!(origin("https", "example.com", 443), "https://example.com");
        assert_eq!(origin("http", "example.com", 443), "http://example.com:443");
        assert_eq!(origin("http", "::1", 8080), "http://[::1]:8080");
    }
}
