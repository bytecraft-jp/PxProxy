//! JWT のチェック（alg: none・推測しやすい秘密鍵・有効期限なし・機密らしい項目・ヘッダでの鍵の指定）

use std::sync::LazyLock;

use regex::Regex;

use super::{Found, JWT_KEY_HEADER, JWT_NO_EXP, JWT_NONE, JWT_SENSITIVE_CLAIM, JWT_WEAK_SECRET};
use crate::codec::base64_decode;

/// JWT（ヘッダは必ず `{"` = `eyJ` で始まる）
static JWT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*").expect("valid regex"));

/// よく使われる（推測しやすい）HMAC の秘密鍵。チュートリアルやライブラリの既定値など
const WEAK_JWT_SECRETS: &[&str] = &[
    "secret", "secretkey", "secret_key", "secret-key", "mysecret", "my_secret", "supersecret", "jwt", "jwtsecret",
    "jwt_secret", "jwt-secret", "your-256-bit-secret", "your-384-bit-secret", "your-512-bit-secret", "your_jwt_secret",
    "your-secret-key", "changeme", "change_me", "changethis", "password", "passw0rd", "123456", "1234567890", "qwerty",
    "admin", "test", "key", "default", "s3cr3t", "secret123", "token", "",
];

/// ペイロードにあると気にする項目（小文字）。メールアドレスなどは OIDC の ID トークンに普通に入るので見ない
const SENSITIVE_CLAIMS: &[&str] = &[
    "password", "passwd", "pwd", "pass", "secret", "client_secret", "api_key", "apikey", "private_key", "credit_card",
    "card_number", "cvv", "ssn",
];

/// 検証に使う鍵を指定するヘッダの項目
const KEY_HEADERS: &[&str] = &["jku", "x5u", "jwk"];

/// 1 つの文字列の中で調べる JWT の数の上限
const MAX_JWTS: usize = 20;

impl Found {
    /// `text` に含まれる JWT を調べる。`place` は見つかった場所。
    pub(super) fn check_jwts(&mut self, text: &str, place: &str) {
        for m in JWT_RE.find_iter(text).take(MAX_JWTS) {
            let token = m.as_str();
            if !self.seen_jwts.insert(token.to_string()) {
                continue;
            }
            let mut parts = token.splitn(3, '.');
            let (Some(h), Some(p), Some(s)) = (parts.next(), parts.next(), parts.next()) else { continue };
            let Some(header) = base64_decode(h).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else {
                continue;
            };
            let alg = header.get("alg").and_then(|a| a.as_str()).unwrap_or("");
            let hmac_alg = match alg {
                "HS256" => Some(ring::hmac::HMAC_SHA256),
                "HS384" => Some(ring::hmac::HMAC_SHA384),
                "HS512" => Some(ring::hmac::HMAC_SHA512),
                _ => None,
            };
            if alg.eq_ignore_ascii_case("none") {
                self.add(JWT_NONE, format!("{place}: alg={alg}"));
            } else if let Some(hmac_alg) = hmac_alg
                && let Some(sig) = base64_decode(s)
            {
                let signed = &token[..h.len() + 1 + p.len()];
                if let Some(secret) = WEAK_JWT_SECRETS
                    .iter()
                    .find(|k| ring::hmac::verify(&ring::hmac::Key::new(hmac_alg, k.as_bytes()), signed.as_bytes(), &sig).is_ok())
                {
                    self.add(JWT_WEAK_SECRET, format!("{place}: {alg} の秘密鍵 \"{secret}\""));
                }
            }
            for key in KEY_HEADERS.iter().filter(|k| header.get(**k).is_some()) {
                self.add(JWT_KEY_HEADER, format!("{place}: {key}"));
            }
            let payload = base64_decode(p).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
            if let Some(claims) = payload.as_ref().and_then(|v| v.as_object()) {
                if !claims.contains_key("exp") {
                    self.add(JWT_NO_EXP, format!("{place}: alg={alg}"));
                }
                for key in claims.keys().filter(|k| SENSITIVE_CLAIMS.contains(&k.to_ascii_lowercase().as_str())) {
                    self.add(JWT_SENSITIVE_CLAIM, format!("{place}: {key}"));
                }
            }
        }
    }
}
