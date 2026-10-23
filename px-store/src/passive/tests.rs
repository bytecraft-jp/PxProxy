//! パッシブチェックのテスト（すべて `scan` を通して調べる）

use super::*;
use crate::codec::base64_decode;

fn exchange<'a>(scheme: &'a str, target: &'a str, req: &'a [u8], res: &'a [u8], body: &'a [u8]) -> Exchange<'a> {
    Exchange {
        scheme,
        host: "example.com",
        method: "GET",
        target,
        req_head: req,
        req_body: b"",
        res_head: Some(res),
        res_body: body,
    }
}

fn ids(hits: &[Hit]) -> Vec<&'static str> {
    let mut v: Vec<_> = hits.iter().map(|h| h.check.id).collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn html_without_security_headers() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.1\r\n\
                Set-Cookie: SID=abc; Path=/\r\nSet-Cookie: old=; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n";
    let hits = scan(&exchange("https", "/?token=x&q=1", b"GET / HTTP/1.1\r\n\r\n", res, b"<html></html>"));
    assert_eq!(
        ids(&hits),
        [
            "cache-sensitive", "clickjacking", "cookie-no-httponly", "cookie-no-samesite", "cookie-no-secure",
            "csp-missing", "hsts-missing", "nosniff-missing", "sensitive-query", "server-version", "tech"
        ]
    );
    assert!(hits.iter().all(|h| h.detail != "old"), "削除用の Cookie は対象外");
    assert!(hits.iter().any(|h| h.check.id == "sensitive-query" && h.detail == "token"));
}

#[test]
fn well_configured_response_is_quiet() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nStrict-Transport-Security: max-age=1\r\n\
                Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\
                Set-Cookie: SID=abc; Secure; HttpOnly; SameSite=Lax\r\nServer: nginx\r\nCache-Control: no-store\r\n\r\n";
    let body = b"<p>ok 1.2.3.4 192.168.1.10.5</p><!-- header --><!--[if IE]>debug<![endif]-->\
                 <link rel=canonical href=http://example.com/><script src=https://cdn.example.com/a.js></script>";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(hits.iter().map(|h| (h.check.id, h.detail.as_str())).collect::<Vec<_>>(), [("tech", "nginx（server: nginx）")]);
}

fn techs(hits: &[Hit]) -> Vec<&str> {
    hits.iter().filter(|h| h.check.id == "tech").map(|h| h.detail.as_str()).collect()
}

#[test]
fn tech_detection() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.58 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2\r\n\
                Set-Cookie: PHPSESSID=a; Path=/\r\nSet-Cookie: laravel_session=b\r\nSet-Cookie: JSESSIONID=c\r\n\r\n";
    let body = br#"<meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/a.css">
                   <script src="/js/jquery-3.6.0.min.js"></script><div data-v-1a2b3c4d></div>"#;
    let hits = scan(&exchange("https", "/index.php", b"GET /index.php HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "Apache HTTP Server（server: Apache/2.4.58 (Ubuntu)）",
            "PHP（x-powered-by: PHP/8.1.2）",
            "PHP（Set-Cookie: PHPSESSID）",
            "Java（Set-Cookie: JSESSIONID）",
            "Laravel（Set-Cookie: laravel_session）",
            "PHP（/index.php）",
            "WordPress（HTML: /wp-content/）",
            "Vue.js（HTML: data-v-1a2b3c4d）",
            "jQuery（HTML: jquery-3.6.0.min.js）",
            "WordPress（HTML: <meta name=\"generator\" content=\"WordPress 6.4.2）",
        ]
    );

    // ほかの規則に無い X-Powered-By・generator はその値を技術名にする。規則が当たった値は重ねて出さない
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: Express\r\nX-Generator: Hugo 0.120\r\n\r\n";
    let body = br#"<meta content="Hugo 0.120" name="generator"><meta name=generator content="MyCMS 2">"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "Express (Node.js)（x-powered-by: Express）",
            "Hugo 0.120（x-generator: Hugo 0.120）",
            "MyCMS 2（HTML: <meta name=generator content=\"MyCMS 2）",
            "Hugo 0.120（HTML: <meta content=\"Hugo 0.120\" name=\"generator）",
        ]
    );

    // 404 のパスは手掛かりにしない
    let res = b"HTTP/1.1 404 Not Found\r\n\r\n";
    assert!(techs(&scan(&exchange("https", "/a.aspx", b"GET /a.aspx HTTP/1.1\r\n\r\n", res, b""))).is_empty());
}

/// テスト用に JWT を作る（`secret` が Some なら HS256 で署名、None なら alg: none）。
fn jwt(payload: &str, secret: Option<&str>) -> String {
    fn b64(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
            for i in 0..=c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }
    let header = if secret.is_some() { r#"{"alg":"HS256","typ":"JWT"}"# } else { r#"{"alg":"none"}"# };
    let signed = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = secret.map_or(String::new(), |k| {
        b64(ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, k.as_bytes()), signed.as_bytes()).as_ref())
    });
    format!("{signed}.{sig}")
}

#[test]
fn jwt_checks() {
    let base64 = base64_decode("eyJhbGciOiJIUzI1NiJ9").unwrap();
    assert_eq!(base64, br#"{"alg":"HS256"}"#);

    let weak = jwt(r#"{"sub":"a","exp":1}"#, Some("secret"));
    let strong = jwt(r#"{"sub":"a","exp":1}"#, Some("k9$Lq2!vZ7xR-unguessable"));
    let none = jwt(r#"{"sub":"a"}"#, None);
    let req = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {weak}\r\nCookie: s={none}; t={strong}\r\n\r\n");
    let res = b"HTTP/1.1 204 No Content\r\n\r\n";
    let hits = scan(&exchange("https", "/", req.as_bytes(), res, b""));
    assert_eq!(ids(&hits), ["jwt-alg-none", "jwt-no-exp", "jwt-weak-secret"]);
    assert!(hits.iter().any(|h| h.check.id == "jwt-weak-secret" && h.detail == "リクエスト: HS256 の秘密鍵 \"secret\""));
    assert_eq!(hits.iter().filter(|h| h.check.id == "jwt-weak-secret").count(), 1, "強い鍵は検出しない");

    // レスポンスの Body（ログインの応答など）も調べる
    let body = format!(r#"{{"token":"{}"}}"#, jwt(r#"{"sub":"b"}"#, Some("your-256-bit-secret")));
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let hits = scan(&exchange("https", "/login", b"POST /login HTTP/1.1\r\n\r\n", res, body.as_bytes()));
    assert_eq!(ids(&hits), ["jwt-no-exp", "jwt-weak-secret"]);
}

#[test]
fn cache_source_map_comment_and_mixed_content() {
    let req = b"GET /api/me HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n";
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: max-age=60\r\n\r\n";
    let hits = scan(&exchange("https", "/api/me", req, res, b"{}"));
    assert_eq!(ids(&hits), ["cache-sensitive"]);
    assert_eq!(hits[0].detail, "/api/me（Authorization 付きのリクエスト）");

    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let hits = scan(&exchange("https", "/app.js", b"GET /app.js HTTP/1.1\r\n\r\n", res, b"x();\n//# sourceMappingURL=app.js.map"));
    assert_eq!(hits.iter().map(|h| (h.check.id, h.detail.as_str())).collect::<Vec<_>>(), [("source-map", "app.js.map")]);
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let map = br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#;
    let hits = scan(&exchange("https", "/app.js.map", b"GET /app.js.map HTTP/1.1\r\n\r\n", res, map));
    assert_eq!(ids(&hits), ["source-map"]);

    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nStrict-Transport-Security: max-age=1\r\n\
                Content-Security-Policy: frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let body = b"<!-- TODO: remove test account admin/admin --><!-- nav -->\
                 <script src=\"http://cdn.example.com/a.js\"></script><link rel=stylesheet href='http://x.test/a.css'>";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(ids(&hits), ["html-comment", "mixed-content"]);
    assert!(hits.iter().any(|h| h.check.id == "html-comment" && h.detail == "TODO: remove test account admin/admin"));
    assert_eq!(hits.iter().filter(|h| h.check.id == "mixed-content").count(), 2);
}

#[test]
fn body_patterns() {
    let res = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n";
    let body = b"<b>Warning</b>: mysql_fetch_array() expects ... You have an error in your SQL syntax near '1'\n\
                 Traceback (most recent call last):\n internal 10.0.0.12 and 8.8.8.8";
    let hits = scan(&exchange("http", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(ids(&hits), ["error-message", "private-ip", "sql-error"]);
    assert!(hits.iter().any(|h| h.check.id == "private-ip" && h.detail == "10.0.0.12"));
}

#[test]
fn gzip_body_is_decoded() {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(b"ORA-00933: SQL command not properly ended").unwrap();
    let body = enc.finish().unwrap();
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, &body));
    assert_eq!(ids(&hits), ["sql-error"]);
}

#[test]
fn cors_and_plain_http_credentials() {
    let req = b"GET / HTTP/1.1\r\nOrigin: https://evil.test\r\nAuthorization: Basic dTpw\r\n\r\n";
    let res = b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: https://evil.test\r\nAccess-Control-Allow-Credentials: true\r\n\r\n";
    assert_eq!(ids(&scan(&exchange("http", "/", req, res, b""))), ["basic-auth-http", "cors-reflect-credentials"]);
    let mut x = exchange("http", "/login", b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n", b"HTTP/1.1 302 Found\r\n\r\n", b"");
    x.req_body = b"user=a&password=b";
    assert_eq!(ids(&scan(&x)), ["password-over-http"]);
}

/// あるチェックの detail
fn details<'a>(hits: &'a [Hit], id: &str) -> Vec<&'a str> {
    hits.iter().filter(|h| h.check.id == id).map(|h| h.detail.as_str()).collect()
}

#[test]
fn cookie_settings_methods_and_internal_hosts_in_headers() {
    let res = b"HTTP/1.1 200 OK\r\nAllow: GET, POST, PUT, DELETE, TRACE\r\nX-Backend: app01.prod.internal\r\n\
                Set-Cookie: a=1; Secure; HttpOnly; SameSite=None\r\nSet-Cookie: b=1; HttpOnly; SameSite=None\r\n\
                Set-Cookie: c=1; Secure; HttpOnly; SameSite=Lax; Domain=.example.com\r\n\
                Set-Cookie: d=1; Secure; HttpOnly; SameSite=Lax; Domain=www.example.com\r\n\r\n";
    let mut x = exchange("https", "/", b"OPTIONS / HTTP/1.1\r\n\r\n", res, b"");
    x.host = "www.example.com";
    let hits = scan(&x);
    assert_eq!(details(&hits, "cookie-samesite-none-insecure"), ["b"]);
    assert_eq!(details(&hits, "cookie-broad-domain"), ["c（Domain=example.com）"]);
    assert_eq!(details(&hits, "dangerous-methods"), ["Allow: PUT, DELETE, TRACE"]);
    assert_eq!(details(&hits, "internal-host"), ["app01.prod.internal"]);
}

#[test]
fn json_as_html_graphql_and_internal_hosts_in_body() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
    let hits = scan(&exchange("https", "/api/user", b"GET /api/user HTTP/1.1\r\n\r\n", res, br#" {"name":"<b>x</b>"}"#));
    assert_eq!(details(&hits, "json-as-html"), ["/api/user"]);
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, b"<p>{not json}</p>"));
    assert!(details(&hits, "json-as-html").is_empty());

    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let body = br#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}"#;
    let hits = scan(&exchange("https", "/graphql", b"POST /graphql HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(details(&hits, "graphql-introspection"), ["/graphql"]);

    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
    let body = b"see http://jenkins.corp/job, this.local, api.corp.example.com, ops@mail.lan, e.target.local(), DB.Prod.LOCAL";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(details(&hits, "internal-host"), ["jenkins.corp", "mail.lan", "db.prod.local"]);
    // 接続先自体が内部ホストなら見ない
    let mut x = exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body);
    x.host = "wiki.corp";
    assert!(details(&scan(&x), "internal-host").is_empty());
}

#[test]
fn jwt_claims_and_key_headers() {
    use crate::codec::base64_encode;
    let token = format!(
        "{}.{}.c2ln",
        base64_encode(br#"{"alg":"RS256","jku":"https://evil.test/jwks.json"}"#, true),
        base64_encode(br#"{"sub":"a","exp":1,"email":"a@example.com","Password":"x"}"#, true)
    );
    let req = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n");
    let hits = scan(&exchange("https", "/", req.as_bytes(), b"HTTP/1.1 204 No Content\r\n\r\n", b""));
    assert_eq!(details(&hits, "jwt-key-header"), ["リクエスト: jku"]);
    assert_eq!(details(&hits, "jwt-sensitive-claim"), ["リクエスト: Password"]);
}

#[test]
fn secrets_exposed_files_and_debug_mode() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n";
    let body = format!(
        "const a = \"AKIAIOSFODNN7EXAMPLE\"; const g = \"AIza{}\";\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
        "x".repeat(35)
    );
    let hits = scan(&exchange("https", "/app.js", b"GET /app.js HTTP/1.1\r\n\r\n", res, body.as_bytes()));
    assert_eq!(details(&hits, "secret-exposed"), ["秘密鍵: -----BEGIN RSA PRIVATE KEY-----", "AWS のアクセスキー: AKIAIOSF…（20 文字）"]);
    assert_eq!(details(&hits, "api-key-exposed"), ["Google の API キー: AIzaxxxx…（39 文字）"]);

    // .env・.git は application/octet-stream でも読む
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n";
    let hits = scan(&exchange("https", "/.env", b"GET /.env HTTP/1.1\r\n\r\n", res, b"APP_NAME=shop\nDB_PASSWORD=x\n"));
    assert_eq!(details(&hits, "exposed-file"), ["/.env（.env）"]);
    let hits = scan(&exchange("https", "/.git/config", b"GET /.git/config HTTP/1.1\r\n\r\n", res, b"[core]\n\trepositoryformatversion = 0\n"));
    assert_eq!(details(&hits, "exposed-file"), ["/.git/config（.git の設定）"]);
    let res = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n";
    assert!(details(&scan(&exchange("https", "/.env", b"GET /.env HTTP/1.1\r\n\r\n", res, b"DB_PASSWORD=x\n")), "exposed-file").is_empty());

    let res = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nX-Debug-Token: abc123\r\n\r\n";
    let body = b"<p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>";
    let hits = scan(&exchange("https", "/x", b"GET /x HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(details(&hits, "debug-mode"), ["/x（Symfony のプロファイラ: x-debug-token）", "/x（Django（DEBUG = True））"]);
}

#[test]
fn reflected_input_and_open_redirect() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let target = "/search?q=%3Cscript%3E&name=alice&page=2&on=true";
    let body = b"<p>alice</p><p><script></p><p>page 2 true</p>";
    let hits = scan(&exchange("https", target, b"GET /search HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(details(&hits, "reflected-unescaped"), ["パラメータ q"]);
    assert_eq!(details(&hits, "reflected-input"), ["パラメータ name"]);
    // エスケープされていれば出さない
    let hits = scan(&exchange("https", "/search?q=%3Cb%3E", b"GET /search HTTP/1.1\r\n\r\n", res, b"<p>&lt;b&gt;</p>"));
    assert!(details(&hits, "reflected-unescaped").is_empty());

    let target = "/go?next=https%3A%2F%2Fevil.test%2Fx&redirect_uri=https%3A%2F%2Fapp.test%2Fcb";
    let res = b"HTTP/1.1 302 Found\r\nLocation: https://evil.test/x\r\n\r\n";
    let hits = scan(&exchange("https", target, b"GET /go HTTP/1.1\r\n\r\n", res, b""));
    assert_eq!(details(&hits, "open-redirect"), ["パラメータ next → Location: https://evil.test/x"]);
    // OIDC の redirect_uri・同じホストへのリダイレクトは出さない
    let res = b"HTTP/1.1 302 Found\r\nLocation: https://app.test/cb?code=1\r\n\r\n";
    assert!(details(&scan(&exchange("https", target, b"GET /go HTTP/1.1\r\n\r\n", res, b"")), "open-redirect").is_empty());
    let res = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/home\r\n\r\n";
    let target = "/go?next=https%3A%2F%2Fexample.com%2Fhome";
    assert!(details(&scan(&exchange("https", target, b"GET /go HTTP/1.1\r\n\r\n", res, b"")), "open-redirect").is_empty());
}

#[test]
fn serialized_objects() {
    use crate::codec::base64_encode;
    let java = base64_encode(&[0xAC, 0xED, 0x00, 0x05, 0x73, 0x72, 0x00, 0x04, 0x55], false);
    let ruby = base64_encode(&[0x04, 0x08, b'{', 0x06, b':', 0x06, b'E', b'F', b'I', b'"', 0x06, b'x'], true);
    let req = format!("POST /api HTTP/1.1\r\nCookie: data={java}; sess=abcdefghijklmnopqrstuvwx\r\nContent-Type: application/octet-stream\r\n\r\n");
    let res = format!("HTTP/1.1 200 OK\r\nSet-Cookie: _app_session={ruby}--0123abcd; Secure; HttpOnly; SameSite=Lax\r\n\r\n");
    let mut x = exchange("https", "/api?obj=O%3A4%3A%22User%22%3A1%3A%7Bs%3A4%3A%22name%22%3B%7D", req.as_bytes(), res.as_bytes(), b"");
    x.req_body = b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00}\x94.";
    let hits = scan(&x);
    assert_eq!(
        details(&hits, "serialized-object"),
        [
            "パラメータ obj: PHP",
            "Cookie data: Java（Base64）",
            "リクエストの Body: Python pickle",
            "Set-Cookie _app_session: Ruby Marshal（Base64）",
        ]
    );
}

#[test]
fn laravel_with_debugbar() {
    let res = b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.5.12\r\nContent-Type: text/html; charset=utf-8\r\n\
                Cache-Control: no-cache, private\r\nphpdebugbar-id: 01M5M44SMXXJ2G7XC0GH5ZERQ2\r\n\
                Set-Cookie: XSRF-TOKEN=eyJpdiI6Ii9oeUVyazhI%3D; path=/; samesite=lax\r\n\
                Set-Cookie: secumag_session=eyJpdiI6IkhkSnNJTHVP%3D; path=/; httponly; samesite=lax\r\n\r\n";
    let body = br#"<html><head><script type="module" src="http://localhost:8000/build/assets/app-DjMj1foh.js"></script></head>
<body><div id="app"></div>
<!-- Laravel Debugbar Widget -->
<script type="text/javascript" src="http://localhost:8000/_debugbar/assets?type=js&mtime=1790244329"></script>
<script>const phpdebugbar = new PhpDebugBar.DebugBar({"theme":"auto"});
phpdebugbar.addDataSet({"name":"vendor\/laravel\/framework\/src\/Illuminate\/Auth\/SessionGuard.php",
"tooltip":{"Laravel Version":"13.35.0","PHP Version":"8.5.12","Debug Mode":"Enabled"}});</script></body></html>"#;
    let mut x = exchange("http", "/admin/projects", b"GET /admin/projects HTTP/1.1\r\n\r\n", res, body);
    x.host = "localhost";
    let hits = scan(&x);
    assert_eq!(
        techs(&hits),
        [
            "PHP（x-powered-by: PHP/8.5.12）",
            "Laravel（Set-Cookie: XSRF-TOKEN の値（eyJpdiI6Ii9o…））",
            "Laravel（Set-Cookie: secumag_session の値（eyJpdiI6Ikhk…））",
            "PHP DebugBar（phpdebugbar-id: 01M5M44SMXXJ2G7XC0GH5ZERQ2）",
            "Laravel（HTML: \"Laravel Version\":\"13.35.0\"）",
            "Laravel（HTML: vendor\\/laravel\\/framework\\/）",
            "Laravel Debugbar（HTML: <!-- Laravel Debugbar Widget -->）",
            "PHP DebugBar（HTML: PhpDebugBar.DebugBar(）",
            "Laravel（HTML: /build/assets/app-DjMj1foh.js）",
            "Vite（HTML: /assets/app-DjMj1foh.js）",
        ]
    );
    assert_eq!(
        details(&hits, "debug-mode"),
        [
            "/admin/projects（PHP DebugBar: phpdebugbar-id）",
            "/admin/projects（PHP DebugBar）",
            "/admin/projects（Laravel（Debug Mode: Enabled））",
        ]
    );
}

#[test]
fn rails_vue_vite_and_laravel_assets() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    // Rails: csrf-param・rails-ujs・Sprockets のダイジェスト
    let body = br#"<meta name="csrf-param" content="authenticity_token"/><meta name="csrf-token" content="x"/>
<link rel="stylesheet" href="/assets/application-0527ead57ede299564aeddb9dc5177595142469d0d5ce04cb88aeb3fdb06bd73.css">
<a data-remote="true" rel="nofollow" data-method="post" href="/aggregation_queues/bulk_create"></a>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "Ruby on Rails（HTML: name=\"csrf-param\" content=\"authenticity_token）",
            "Ruby on Rails（HTML: data-remote=\"true\"）",
            "Ruby on Rails（HTML: /assets/application-0527ead57ede299564aeddb9dc5177595142469d…）",
        ]
    );

    // Vite + Vue（ライブラリごとのチャンク）。id="app" だけでは Vue としない
    let body = br#"<script type="module" src="/assets/app-CRnJvzjw.js"></script>
<link rel="modulepreload" href="/assets/vendor-vue-DlaLKwqx.js"><link rel="modulepreload" href="/assets/CustomerStyle-C-953wl7.js">
<div id="app"></div>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(techs(&hits), ["Vue.js（HTML: /vendor-vue-DlaLKwqx.js）", "Vite（HTML: /assets/app-CRnJvzjw.js）"]);
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, br#"<div id="app"></div>"#));
    assert!(techs(&hits).is_empty());

    // Laravel の bootstrap.js のチャンク。/build/assets/ の外なら CSS の Bootstrap とも Laravel ともしない
    let body = br#"<link rel="modulepreload" href="/build/assets/bootstrap-Bwb_c_h5.js">"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "Laravel（HTML: /build/assets/bootstrap-Bwb_c_h5.js）",
            "Vite（HTML: /assets/bootstrap-Bwb_c_h5.js）",
        ]
    );
    let body = br#"<script src="/js/bootstrap-Bwb_c_h5.js"></script>"#;
    assert!(techs(&scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body))).is_empty());

    // ファイル自体を取りに行った通信のパス
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\r\n";
    let hits = scan(&exchange("https", "/build/assets/vendor-vue-DlaLKwqx.js", b"GET / HTTP/1.1\r\n\r\n", res, b""));
    assert_eq!(
        techs(&hits),
        [
            "Laravel（/build/assets/vendor-vue-DlaLKwqx.js）",
            "Vite（/build/assets/vendor-vue-DlaLKwqx.js）",
            "Vue.js（/build/assets/vendor-vue-DlaLKwqx.js）",
        ]
    );
}

#[test]
fn webpack_sentry_and_graphql() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    // Twitch のような webpack の SPA
    let body = br#"<link href="https://assets.twitch.tv/assets/core-ed50dd7cf0ed58d80a54.css" rel="stylesheet">
<script>function fetchlike(e){return fetch("https://gql.twitch.tv/gql",e)}
var query='query PlaybackAccessToken_Template($login: String!) {  streamPlaybackAccessToken(channelName: $login) {    value    __typename  }}';</script>
<script>!function(){e._sentryDebugIds=e._sentryDebugIds||{},e._sentryDebugIdIdentifier="sentry-dbid-d0c01519"}(),
p.f={},p.e=e=>Promise.all(Object.keys(p.f).reduce((a,s)=>(p.f[s](e,a),a),[]))</script>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "webpack（HTML: .e=e=>Promise.all(Object.keys(p.f)）",
            "webpack（HTML: -ed50dd7cf0ed58d80a54.css）",
            "Sentry（HTML: _sentryDebugIds）",
            "GraphQL（HTML: \"https://gql.twitch.tv/gql\"）",
            "GraphQL（HTML: query PlaybackAccessToken_Template($login: String!) { stream…）",
        ]
    );

    // 縮める前の名前・Create React App のチャンク・相対パスの /graphql
    let body = br#"<script src="/static/js/main.3f2a1b4c.chunk.js"></script><script>self.webpackChunkapp=[];fetch('/api/graphql',{})</script>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "webpack（HTML: webpackChunkapp）",
            "webpack（HTML: /static/js/main.3f2a1b4c.chunk.js）",
            "GraphQL（HTML: '/api/graphql'）",
        ]
    );

    // Vite の 8 文字・Sprockets の 64 桁は webpack にしない。/graphql という語だけの文も GraphQL にしない
    let body = br#"<script src="/assets/app-CRnJvzjw.js"></script><link href="/assets/application-0527ead57ede299564aeddb9dc5177595142469d0d5ce04cb88aeb3fdb06bd73.css"><p>see /graphql docs</p>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert!(techs(&hits).iter().all(|t| !t.starts_with("webpack") && !t.starts_with("GraphQL")), "{:?}", techs(&hits));

    // 通信のパス
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let hits = scan(&exchange("https", "/gql", b"POST /gql HTTP/1.1\r\n\r\n", res, b"{}"));
    assert_eq!(techs(&hits), ["GraphQL（/gql）"]);
}

#[test]
fn x_com_react_native_web_on_cloudflare_envoy() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nServer: cloudflare envoy\r\n\
                set-cookie: __cf_bm=oA_l2kkKfCRjYV9C; HttpOnly; SameSite=None; Secure; Path=/; Domain=x.com\r\n\
                x-powered-by: Express\r\n\
                content-security-policy: connect-src 'self' blob: https://api.x.com https://upload.x.com https://sentry.io https://*.sentry.io https://www.google-analytics.com; default-src 'self'\r\n\
                CF-RAY: a4f02d52dded611a-NRT\r\n\r\n";
    let body = br#"<link rel="preload" as="script" href="https://abs.twimg.com/responsive-web/client-web/vendor.35f35d8c35ac2afda.js" />
<link rel="preload" as="script" href="https://abs.twimg.com/responsive-web/client-web/main.02f55579051b838ba.js" />
<link rel="preload" as="font" href="https://abs.twimg.com/responsive-web/client-web/Chirp-Regular.80fda27a.woff2" />
<style id="react-native-stylesheet">[stylesheet-group="0"]{} body{margin:0;}</style>
<div id="react-root" style="height:100%;display:flex;"><div class="css-g5y9jx r-13awgt0 r-12vffkv"></div></div>"#;
    let mut x = exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body);
    x.host = "x.com";
    let hits = scan(&x);
    assert_eq!(
        techs(&hits),
        [
            "Envoy（server: cloudflare envoy）",
            "Cloudflare（server: cloudflare envoy）",
            "Express (Node.js)（x-powered-by: Express）",
            "Cloudflare（cf-ray: a4f02d52dded611a-NRT）",
            "Sentry（content-security-policy: …sentry.io…）",
            "Cloudflare（Set-Cookie: __cf_bm）",
            "React（HTML: id=\"react-root\"）",
            "React Native for Web（HTML: id=\"react-native-stylesheet\"）",
            "webpack（HTML: .35f35d8c35ac2afda.js）",
        ]
    );
}

#[test]
fn bootstrap4_alpha_font_awesome_rocket_loader_and_revive() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n";
    let body = br#"<style>.fa{display:inline-block;font:normal normal normal 14px/1 FontAwesome;font-size:inherit}</style>
<link rel="stylesheet" href="https://suki-kira.com/assets/css/bootstrap-all.css">
<script src="https://code.jquery.com/jquery-3.1.1.min.js" type="25d93f39fe2daa82ea1a535a-text/javascript"></script>
<body class="m-t-3" ontouchstart="if (!window.__cfRLUnblockHandlers) return false; " data-cf-modified-25d93f39fe2daa82ea1a535a-="">
<!-- Revive Adserver JavaScript tag - Generated with Revive Adserver v4.1.4 -->
<script>var m3_u = 'https://tx.example.com/www/delivery/ajs.php'; if (!document.MAX_used) document.MAX_used = ',';</script>
<button class="navbar-toggler hidden-lg-up pull-xs-right" type="button"></button>
<h2 class="h4 tag tag-pill tag-warning">YouTuber</h2><i class="fa fa-diamond"></i>"#;
    let hits = scan(&exchange("https", "/people/vote/x", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "jQuery（HTML: jquery-3.1.1.min.js）",
            "Bootstrap（HTML: class=\"navbar-toggler hidden-lg-up pull-xs-right）",
            "Font Awesome（HTML: font:normal normal normal 14px/1 FontAwesome）",
            "Cloudflare Rocket Loader（HTML: type=\"25d93f39fe2daa82ea1a535a-text/javascript\"）",
            "Revive Adserver（HTML: Generated with Revive Adserver v4.1.4）",
        ]
    );

    // バージョン無しの jQuery・公式の分割ファイル。Laravel の bootstrap チャンクは Bootstrap にしない
    let body = br#"<script src="/js/jquery.min.js"></script><link href="/css/bootstrap-grid.min.css"><script src="/build/assets/bootstrap-Bwb_c_h5.js"></script>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    let t = techs(&hits);
    assert!(t.contains(&"jQuery（HTML: jquery.min.js）"), "{t:?}");
    assert!(t.contains(&"Bootstrap（HTML: bootstrap-grid.min.css）"), "{t:?}");
    assert!(!t.iter().any(|d| d.contains("bootstrap-Bwb_c_h5") && d.starts_with("Bootstrap")), "{t:?}");
}

#[test]
fn avs_video_site_with_old_libraries() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
    let body = br#"<script type="text/javascript">
    var base_url = "https://www.example.net";
    var max_thumb_folders = "32000";
    var tpl_url = "/templates/frontend/bright-orange";
</script>
<script src="https://ajax.googleapis.com/ajax/libs/jquery/1.11.1/jquery.min.js"></script>
<link href="https://cdn.example.net/css/bootstrap.css" rel="stylesheet">
<link href="//netdna.bootstrapcdn.com/font-awesome/4.1.0/css/font-awesome.min.css" rel="stylesheet">
<link href="https://cdn.example.net/media/videojs/video-js.min.css" rel="stylesheet">
<video id="vjsplayer" class="video-js vjs-default-skin" controls></video>
<script src="https://cdn.fluidplayer.com/v3/current/fluidplayer.min.js"></script>
<i class="glyphicon glyphicon-thumbs-up"></i><i class="fa fa-search"></i>"#;
    let hits = scan(&exchange("https", "/video/1/x", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "jQuery（HTML: jquery.min.js）",
            "Bootstrap（HTML: bootstrap.css）",
            "Font Awesome（HTML: class=\"fa fa-search）",
            "jQuery（HTML: /jquery/1.11.1/jquery.min.js）",
            "Font Awesome（HTML: /font-awesome/4.1.0/css/）",
            "Bootstrap（HTML: class=\"glyphicon glyphicon-thumbs-up）",
            "Video.js（HTML: video-js.min.css）",
            "Fluid Player（HTML: cdn.fluidplayer.com/）",
            "AVS (Adult Video Script)（HTML: max_thumb_folders =）",
        ]
    );
}

#[test]
fn rakuten_react_ssr_css_modules_and_oidc() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
    let body = br#"<head><meta charSet="utf-8"/>
<link rel="stylesheet" type="text/css" href="https://r.r10s.jp/com/itempage/assets/app/pages/shop-top/css/pc-1c1186c5ad9cbf7cf7d1.bundle.css"/></head>
<body style="margin:0"><div id="root"><header><div class="container--1kko3"><div class="header-bar-extended--3B3pZ">
<a class="button--1P0_8 size-xs--1BS4t" href="https://login.example.com/sso/authorize?client_id=web&amp;response_type=code&amp;scope=openid&amp;redirect_uri=https%3A%2F%2Fwww.example.com%2Fcb">login</a>
<form action="/search" method="get" autoComplete="off"></form></div></div></header></div></body>"#;
    let hits = scan(&exchange("https", "/shop/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "React（HTML: <meta charSet=\"）",
            "webpack（HTML: -1c1186c5ad9cbf7cf7d1.bundle.css）",
            "CSS Modules（HTML: class=\"container--1kko3\"）",
            "OpenID Connect（HTML: &amp;response_type=code&amp;scope=openid）",
        ]
    );

    // BEM の修飾子（小文字だけ）・小文字の属性名は対象外
    let body = br#"<meta charset="utf-8"><div class="btn btn--large btn--block tw-root--hover"></div><form autocomplete="off"></form>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert!(techs(&hits).is_empty(), "{:?}", techs(&hits));
}

#[test]
fn vue_cli_chunks() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let body = br#"<meta charset=utf-8><title>bank</title>
<link href=/static/css/chunk-00815cde.a77e2424.css rel=prefetch>
<link href=/static/js/chunk-2d0a2dc6.e547ea7c.js rel=prefetch>
<link href=/static/css/app.94102e7e.css rel=stylesheet></head><body><div id=app></div><script src=/static/js/app.c43ad4e6.js></script>"#;
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        ["Vue CLI（HTML: /css/chunk-00815cde.a77e2424.css）", "webpack（HTML: /css/chunk-00815cde.a77e2424.css）"]
    );
    // チャンク自体を取りに行った通信のパス
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n";
    let hits = scan(&exchange("https", "/static/js/chunk-vendors.5b8f1c2a.js", b"GET / HTTP/1.1\r\n\r\n", res, b""));
    assert_eq!(techs(&hits), ["Vue CLI（/static/js/chunk-vendors.5b8f1c2a.js）", "webpack（/static/js/chunk-vendors.5b8f1c2a.js）"]);
    // Create React App のチャンクは Vue CLI にしない
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, br#"<script src="/static/js/2.8f3a1b2c.chunk.js"></script>"#));
    assert!(!techs(&hits).iter().any(|t| t.starts_with("Vue CLI")), "{:?}", techs(&hits));
}

#[test]
fn vite_with_amazon_cognito_and_yubinbango() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let body = br#"<script>
  for (var i = 0; i < localStorage.length; i++) {
    var m = key && key.match(/^CognitoIdentityServiceProvider\.(.+)\.LastAuthUser$/);
  }
</script>
<script type="module" crossorigin src="/mypage/assets/index-Da-sA3mR.js"></script>
<link rel="stylesheet" crossorigin href="/mypage/assets/index-BnlN0J1h.css">
<script src="https://yubinbango.github.io/yubinbango/yubinbango.js" charset="UTF-8"></script><div id="root"></div>"#;
    let hits = scan(&exchange("https", "/mypage/", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "Amazon Cognito（HTML: CognitoIdentityServiceProvider）",
            "YubinBango（HTML: yubinbango.js）",
            "Vite（HTML: /assets/index-Da-sA3mR.js）",
        ]
    );
}

#[test]
fn terasoluna_spring_mvc_and_jquery_ui() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html;charset=UTF-8\r\n\r\n";
    let body = br#"<link rel="stylesheet" href="/app/web/resources/app/css/jquery-ui.css?ver=7.0">
<script type="text/JavaScript" src="/app/web/resources/app/js/libs.js?ver=7.0"></script>
<form id="mainForm" name="mainForm" modelAttribute="mainForm" method="post" action="/app/web/index">
<input type="hidden" name="_TRANSACTION_TOKEN" value="ns~00000000000000000000000000000000~11111111111111111111111111111111"/>
</form>"#;
    let hits = scan(&exchange("https", "/app/web/index", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "jQuery UI（HTML: jquery-ui.css）",
            "TERASOLUNA Server Framework（HTML: _TRANSACTION_TOKEN）",
            "Spring MVC（HTML: _TRANSACTION_TOKEN）",
            "Spring MVC（HTML: <form id=\"mainForm\" name=\"mainForm\" modelAttribute=\"）",
        ]
    );
}

#[test]
fn asp_net_mvc_with_cloudflare_email_obfuscation() {
    let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
    let body = br#"<link href="/bundles/css/App/base?v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1" rel="stylesheet"/>
<span id="email_header"><span class="__cf_email__" data-cfemail="00000000000000">[email&#160;protected]</span></span>
<input name="__RequestVerificationToken" type="hidden" value="dummy" />
<script data-cfasync="false" src="/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js"></script>
<textarea data-val="true" data-val-required="required" id="Message" name="Message"></textarea>
<span class="field-validation-valid" data-valmsg-for="Message" data-valmsg-replace="true"></span>"#;
    let hits = scan(&exchange("https", "/Dashboard", b"GET / HTTP/1.1\r\n\r\n", res, body));
    assert_eq!(
        techs(&hits),
        [
            "ASP.NET（HTML: name=\"__RequestVerificationToken\"）",
            "ASP.NET（HTML: /bundles/css/App/base?v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA…）",
            "ASP.NET MVC（HTML: field-validation-valid）",
            "Cloudflare（HTML: data-cfemail=）",
        ]
    );
}

#[test]
fn unknown_server_header_is_reported_as_is() {
    // 規則に無い Server はそのまま技術名にする
    let res = b"HTTP/1.1 200 OK\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, b""));
    assert_eq!(techs(&hits), ["Microsoft-HTTPAPI/2.0（server: Microsoft-HTTPAPI/2.0）"]);

    // 規則に当たった値は重ねて出さない。後ろに並ぶ部品（OpenSSL・PHP）も拾う
    let res = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2\r\n\r\n";
    let hits = scan(&exchange("https", "/", b"GET / HTTP/1.1\r\n\r\n", res, b""));
    assert_eq!(
        techs(&hits),
        [
            "Apache HTTP Server（server: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2）",
            "PHP（server: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2）",
            "OpenSSL（server: Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2）",
        ]
    );
}
