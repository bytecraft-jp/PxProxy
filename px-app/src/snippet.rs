//! リクエストを curl / PowerShell / fetch / Python のコードにする（開発者へ再現手順として渡す用）。
//!
//! ヘッダは記録した順・大文字小文字のまま出す。Content-Length・Transfer-Encoding・Connection は
//! 各ツールが付け直すので出さない。Host は URL と同じなら省く。

/// 出力する形式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Curl,
    PowerShell,
    Fetch,
    Python,
}

impl Format {
    pub const ALL: [Format; 4] = [Self::Curl, Self::PowerShell, Self::Fetch, Self::Python];

    pub fn label(self) -> &'static str {
        match self {
            Self::Curl => "curl (bash)",
            Self::PowerShell => "PowerShell (Invoke-WebRequest)",
            Self::Fetch => "fetch (JavaScript)",
            Self::Python => "Python (requests)",
        }
    }
}

/// コードにするリクエスト。`head` はリクエスト行とヘッダ（改行は CRLF でも LF でもよい）。
pub struct Request<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub head: &'a [u8],
    /// Transfer-Encoding を外した Body
    pub body: &'a [u8],
}

/// 解析したリクエスト。
struct Parsed {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
}

impl Request<'_> {
    fn parse(&self) -> Parsed {
        let head = String::from_utf8_lossy(self.head);
        let mut lines = head.lines();
        let first = lines.next().unwrap_or("");
        let mut parts = first.split(' ');
        let method = parts.next().filter(|m| !m.is_empty()).unwrap_or("GET").to_string();
        let target = parts.next().unwrap_or("/");
        let authority = px_store::codec::authority(self.scheme, self.host, self.port);
        let url = if target.contains("://") {
            target.to_string()
        } else if target.starts_with('/') {
            format!("{}://{authority}{target}", self.scheme)
        } else {
            format!("{}://{authority}/{target}", self.scheme)
        };
        let headers = lines
            .take_while(|l| !l.is_empty())
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .filter(|(n, v)| {
                let lower = n.to_ascii_lowercase();
                match lower.as_str() {
                    "content-length" | "transfer-encoding" | "connection" | "proxy-connection" => false,
                    "host" => !v.eq_ignore_ascii_case(&authority),
                    _ => !n.is_empty(),
                }
            })
            .collect();
        Parsed { method, url, headers }
    }
}

/// リクエストの URL。
pub fn url(req: &Request<'_>) -> String {
    req.parse().url
}

pub fn render(req: &Request<'_>, format: Format) -> String {
    let p = req.parse();
    match format {
        Format::Curl => curl(&p, req.body),
        Format::PowerShell => powershell(&p, req.body),
        Format::Fetch => fetch(&p, req.body),
        Format::Python => python(&p, req.body),
    }
}

// ---- curl -----------------------------------------------------------------

/// bash の文字列。制御文字・`'` を含むなら `$'…'` にする。
fn sh_quote(s: &[u8]) -> String {
    let plain = std::str::from_utf8(s).ok().filter(|t| !t.contains('\'') && !t.chars().any(char::is_control));
    if let Some(t) = plain {
        return format!("'{t}'");
    }
    let mut out = String::from("$'");
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('\'');
    out
}

fn curl(p: &Parsed, body: &[u8]) -> String {
    let mut args = vec![format!("curl {}", sh_quote(p.url.as_bytes()))];
    match (p.method.as_str(), body.is_empty()) {
        ("GET", true) | ("POST", false) => {}
        ("HEAD", true) => args.push("-I".into()),
        (m, _) => args.push(format!("-X {}", sh_quote(m.as_bytes()))),
    }
    if p.url.contains("/.") {
        // `/../` などをそのまま送る
        args.push("--path-as-is".into());
    }
    for (n, v) in &p.headers {
        args.push(format!("-H {}", sh_quote(format!("{n}: {v}").as_bytes())));
    }
    if !body.is_empty() {
        args.push(format!("--data-binary {}", sh_quote(body)));
    }
    if p.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("accept-encoding")) {
        args.push("--compressed".into());
    }
    args.join(" \\\n  ")
}

// ---- PowerShell -----------------------------------------------------------

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn ps_bytes(body: &[u8]) -> String {
    let list: Vec<String> = body.iter().map(|b| format!("0x{b:02x}")).collect();
    format!("([byte[]]({}))", list.join(","))
}

fn powershell(p: &Parsed, body: &[u8]) -> String {
    let mut args = vec![
        format!("Invoke-WebRequest -UseBasicParsing -Uri {}", ps_quote(&p.url)),
        format!("-Method {}", ps_quote(&p.method)),
    ];
    // User-Agent と Content-Type は -Headers では指定できない
    let mut headers: Vec<(String, String)> = Vec::new();
    for (n, v) in &p.headers {
        match n.to_ascii_lowercase().as_str() {
            "user-agent" => args.push(format!("-UserAgent {}", ps_quote(v))),
            "content-type" => args.push(format!("-ContentType {}", ps_quote(v))),
            _ => match headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(n)) {
                // 連想配列は同じ名前を持てないので、値をつなぐ
                Some((k, existing)) => {
                    let sep = if k.eq_ignore_ascii_case("cookie") { "; " } else { ", " };
                    existing.push_str(sep);
                    existing.push_str(v);
                }
                None => headers.push((n.clone(), v.clone())),
            },
        }
    }
    if !headers.is_empty() {
        let items: Vec<String> = headers.iter().map(|(n, v)| format!("  {} = {}", ps_quote(n), ps_quote(v))).collect();
        args.push(format!("-Headers @{{\n{}\n}}", items.join("\n")));
    }
    if !body.is_empty() {
        let b = match std::str::from_utf8(body) {
            Ok(t) => ps_quote(t),
            Err(_) => ps_bytes(body),
        };
        args.push(format!("-Body {b}"));
    }
    args.join(" `\n  ")
}

// ---- fetch ----------------------------------------------------------------

fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn fetch(p: &Parsed, body: &[u8]) -> String {
    let mut opts = vec![format!("  method: {}", js_string(&p.method))];
    if !p.headers.is_empty() {
        let items: Vec<String> = p.headers.iter().map(|(n, v)| format!("    {}: {}", js_string(n), js_string(v))).collect();
        opts.push(format!("  headers: {{\n{}\n  }}", items.join(",\n")));
    }
    if !body.is_empty() {
        let b = match std::str::from_utf8(body) {
            Ok(t) => js_string(t),
            Err(_) => {
                let list: Vec<String> = body.iter().map(u8::to_string).collect();
                format!("new Uint8Array([{}])", list.join(", "))
            }
        };
        opts.push(format!("  body: {b}"));
    }
    // curl と同じく、リダイレクトは追わない
    opts.push("  redirect: \"manual\"".into());
    format!("fetch({}, {{\n{}\n}});", js_string(&p.url), opts.join(",\n"))
}

// ---- Python ---------------------------------------------------------------

/// Python の文字列（`bytes` なら b'…'）。
fn py_quote(s: &[u8], bytes: bool) -> String {
    fn push(out: &mut String, c: char) {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    let mut out = String::from(if bytes { "b'" } else { "'" });
    match std::str::from_utf8(s).ok().filter(|_| !bytes) {
        Some(t) => t.chars().for_each(|c| push(&mut out, c)),
        // b'…' に書けるのは ASCII だけ
        None => s.iter().for_each(|&b| if b.is_ascii() { push(&mut out, b as char) } else { out.push_str(&format!("\\x{b:02x}")) }),
    }
    out.push('\'');
    out
}

fn python(p: &Parsed, body: &[u8]) -> String {
    let mut out = String::from("import requests\n\n");
    // 辞書は同じ名前を持てないので、重複したヘッダは値をつなぐ
    let mut headers: Vec<(String, String)> = Vec::new();
    for (n, v) in &p.headers {
        match headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(n)) {
            Some((k, existing)) => {
                let sep = if k.eq_ignore_ascii_case("cookie") { "; " } else { ", " };
                existing.push_str(sep);
                existing.push_str(v);
            }
            None => headers.push((n.clone(), v.clone())),
        }
    }
    out.push_str("headers = {\n");
    for (n, v) in &headers {
        out.push_str(&format!("    {}: {},\n", py_quote(n.as_bytes(), false), py_quote(v.as_bytes(), false)));
    }
    out.push_str("}\n");
    let mut args = vec![py_quote(p.method.as_bytes(), false), py_quote(p.url.as_bytes(), false), "headers=headers".into()];
    if !body.is_empty() {
        let b = py_quote(body, std::str::from_utf8(body).is_err());
        out.push_str(&format!("data = {b}\n"));
        args.push("data=data".into());
    }
    args.push("allow_redirects=False".into());
    out.push_str(&format!("\nresponse = requests.request({})\nprint(response.status_code)\nprint(response.text)\n", args.join(", ")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(head: &'a str, body: &'a [u8]) -> Request<'a> {
        Request { scheme: "https", host: "api.example.com", port: 443, head: head.as_bytes(), body }
    }

    const POST: &str = "POST /v1/users?x=1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\nCookie: a=1\r\nCookie: b=2\r\nAccept-Encoding: gzip\r\n\r\n";

    #[test]
    fn curl_keeps_header_order_and_quotes() {
        let out = render(&req(POST, br#"{"n":"it's"}"#), Format::Curl);
        assert_eq!(
            out,
            "curl 'https://api.example.com/v1/users?x=1' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Cookie: a=1' \\\n  \
             -H 'Cookie: b=2' \\\n  -H 'Accept-Encoding: gzip' \\\n  --data-binary $'{\"n\":\"it\\'s\"}' \\\n  --compressed"
        );
        let get = render(&req("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", b""), Format::Curl);
        assert_eq!(get, "curl 'https://api.example.com/' \\\n  -H 'Host: other.example'", "Host が違えば残す");
        let put = render(&Request { port: 8443, ..req("PUT /a/../b HTTP/1.1\n\n", b"\x00\xff") }, Format::Curl);
        assert_eq!(put, "curl 'https://api.example.com:8443/a/../b' \\\n  -X 'PUT' \\\n  --path-as-is \\\n  --data-binary $'\\x00\\xff'");
    }

    #[test]
    fn powershell_moves_restricted_headers() {
        let out = render(&req(POST, b"{}"), Format::PowerShell);
        assert!(out.starts_with("Invoke-WebRequest -UseBasicParsing -Uri 'https://api.example.com/v1/users?x=1' `\n  -Method 'POST'"), "{out}");
        assert!(out.contains("-ContentType 'application/json'"), "{out}");
        assert!(out.contains("'Cookie' = 'a=1; b=2'"), "{out}");
        assert!(out.ends_with("-Body '{}'"), "{out}");
        assert!(render(&req("POST / HTTP/1.1\n\n", b"\x01\xfe"), Format::PowerShell).ends_with("-Body ([byte[]](0x01,0xfe))"));
    }

    #[test]
    fn fetch_and_python() {
        let out = render(&req(POST, b"{\"a\":\"\n\"}"), Format::Fetch);
        assert!(out.starts_with("fetch(\"https://api.example.com/v1/users?x=1\", {\n  method: \"POST\",\n  headers: {\n    \"Content-Type\": \"application/json\","), "{out}");
        assert!(out.contains("  body: \"{\\\"a\\\":\\\"\\n\\\"}\""), "{out}");
        let py = render(&req(POST, b"q='x'"), Format::Python);
        assert!(py.contains("    'Cookie': 'a=1; b=2',\n"), "{py}");
        assert!(py.contains("data = 'q=\\'x\\''\n"), "{py}");
        assert!(py.contains("requests.request('POST', 'https://api.example.com/v1/users?x=1', headers=headers, data=data, allow_redirects=False)"), "{py}");
        let bin = render(&req("POST / HTTP/1.1\n\n", b"a\x00\xe3"), Format::Python);
        assert!(bin.contains("data = b'a\\x00\\xe3'"), "{bin}");
    }
}
