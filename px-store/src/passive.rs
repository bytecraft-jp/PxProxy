//! パッシブチェック: 記録した通信を眺めるだけで分かる問題（ヘッダの欠落・Cookie の属性・
//! エラーメッセージの露出など）を印付けする。通信は送らない。
//! writer スレッドで実行するので、プロキシの転送は待たせない。
//!
//! 調べる順は リクエスト（[`request`]）→ レスポンスヘッダ（[`response_head`]）→ 本文（[`response_body`]）。
//! JWT（[`jwt`]）・使われている技術（[`tech`]）・シリアライズされたオブジェクト（[`serialized`]）は、
//! いくつかの段階から呼ぶ。本文からは、見えてはいけないもの（[`exposure`]）と入力値の反射（[`reflection`]）も調べる。

mod exposure;
mod jwt;
mod reflection;
mod request;
mod response_body;
mod response_head;
mod serialized;
mod tech;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::HashSet;

use crate::headers::{content_type, header_value};
use crate::text::truncate_str;

/// 重要度。値は DB に保存するので変更しないこと（大きいほど重い）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

impl Severity {
    pub const ALL: [Severity; 4] = [Self::High, Self::Medium, Self::Low, Self::Info];

    pub fn from_i64(v: i64) -> Self {
        match v {
            3 => Self::High,
            2 => Self::Medium,
            1 => Self::Low,
            _ => Self::Info,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::High => "高",
            Self::Medium => "中",
            Self::Low => "低",
            Self::Info => "情報",
        }
    }
}

/// チェックの種類。`id` は DB に保存する。
#[derive(Debug, PartialEq, Eq)]
pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
}

macro_rules! checks {
    ($($name:ident = ($id:literal, $sev:ident, $title:literal, $desc:literal);)*) => {
        $(const $name: &Check = &Check { id: $id, title: $title, severity: Severity::$sev, description: $desc };)*
        /// すべてのチェック
        pub const CHECKS: &[&Check] = &[$($name),*];
    };
}

checks! {
    SECRET_EXPOSED = ("secret-exposed", High, "秘密情報の露出",
        "レスポンスに秘密鍵や、クラウド・外部サービスのアクセスキー・トークンらしき文字列が含まれています。有効なものか確認し、無効化してください。");
    REFLECTED_UNESCAPED = ("reflected-unescaped", Medium, "入力値がエスケープされずに反射",
        "記号（< > \" '）を含むパラメータの値が、そのまま HTML に出ています。反射型 XSS の候補です。");
    EXPOSED_FILE = ("exposed-file", Medium, "公開すべきでないファイル・画面",
        ".git の設定・.env・phpinfo()・Spring Boot Actuator・Apache の server-status など、内部の情報を含むものが取得できます。");
    DEBUG_MODE = ("debug-mode", Medium, "デバッグモード",
        "フレームワークのデバッグ画面やプロファイラが有効です。設定値やソースコードが読めることがあります。");
    SERIALIZED_OBJECT = ("serialized-object", Medium, "シリアライズされたオブジェクト",
        "パラメータ・Cookie・Body に Java・PHP・.NET・Python・Ruby のシリアライズ形式のデータがあります。サーバが受け取って復元しているなら、安全でないデシリアライズの候補です。");
    OPEN_REDIRECT = ("open-redirect", Low, "オープンリダイレクトの候補",
        "パラメータで渡した別ホストの URL へリダイレクトしています。任意の URL へ飛ばせないか確認してください。");
    JWT_WEAK_SECRET =("jwt-weak-secret", High, "JWT が推測しやすい秘密鍵で署名されている",
        "HMAC（HS256 など）で署名された JWT の秘密鍵が、よく使われる文字列（secret など）でした。誰でも任意の内容の JWT を作れます。");
    JWT_NONE = ("jwt-alg-none", Medium, "JWT の署名アルゴリズムが none",
        "ヘッダの alg が none の JWT です。サーバが受け付けると、署名なしで内容を書き換えられます。");
    SQL_ERROR = ("sql-error", Medium, "SQL のエラーメッセージ",
        "レスポンスにデータベースのエラーメッセージが含まれています。SQL インジェクションの手掛かりになります。");
    PASSWORD_OVER_HTTP = ("password-over-http", Medium, "パスワードを平文 HTTP で送受信",
        "パスワード入力欄のあるページ、またはパスワードらしきパラメータを HTTPS を使わずにやり取りしています。");
    BASIC_AUTH_HTTP = ("basic-auth-http", Medium, "Basic 認証を平文 HTTP で送信",
        "Authorization: Basic ヘッダを HTTPS を使わずに送っています。資格情報が盗聴されます。");
    CORS_REFLECT = ("cors-reflect-credentials", Medium, "CORS: 任意のオリジンを資格情報付きで許可",
        "Access-Control-Allow-Origin がリクエストの Origin（別オリジン）をそのまま返し、Access-Control-Allow-Credentials: true です。");
    ERROR_MESSAGE = ("error-message", Low, "エラーメッセージ・スタックトレースの露出",
        "レスポンスに例外やスタックトレース、言語処理系のエラーが含まれています。内部構成の手掛かりになります。");
    COOKIE_NO_SECURE = ("cookie-no-secure", Low, "Cookie に Secure 属性がない",
        "HTTPS で発行した Cookie に Secure 属性がなく、平文 HTTP の通信でも送られます。");
    COOKIE_NO_HTTPONLY = ("cookie-no-httponly", Low, "Cookie に HttpOnly 属性がない",
        "JavaScript から読める Cookie です。セッション Cookie なら XSS で盗まれます。");
    HSTS_MISSING = ("hsts-missing", Low, "Strict-Transport-Security がない",
        "HTTPS の HTML レスポンスに HSTS ヘッダがありません。");
    CLICKJACKING = ("clickjacking", Low, "フレーム埋め込みの制限がない",
        "HTML レスポンスに X-Frame-Options も CSP の frame-ancestors もありません（クリックジャッキング）。");
    SENSITIVE_QUERY = ("sensitive-query", Low, "URL に機密らしきパラメータ",
        "パスワードやトークンらしきパラメータが URL のクエリに含まれています。ログや Referer に残ります。");
    DIRECTORY_LISTING = ("directory-listing", Low, "ディレクトリ一覧",
        "Web サーバのディレクトリ一覧が表示されています。");
    MIXED_CONTENT = ("mixed-content", Low, "HTTPS のページから HTTP で読み込み（混在コンテンツ）",
        "HTTPS の HTML が script / iframe / link / form などで平文 HTTP の URL を参照しています。改ざん・盗聴の入口になります。");
    CACHEABLE_SENSITIVE = ("cache-sensitive", Low, "機密らしい応答のキャッシュを禁止していない",
        "Set-Cookie を含む、または Authorization 付きのリクエストへの応答に Cache-Control: no-store / private / no-cache がありません。共有キャッシュやブラウザに残るおそれがあります。");
    JWT_NO_EXP = ("jwt-no-exp", Info, "JWT に有効期限（exp）がない",
        "ペイロードに exp クレームの無い JWT です。漏れたトークンをいつまでも使えるおそれがあります。");
    SOURCE_MAP = ("source-map", Info, "ソースマップの公開",
        "JavaScript / CSS がソースマップを参照しているか、ソースマップ自体が取得できます。元のソースコードやコメントが読めます。");
    HTML_COMMENT = ("html-comment", Info, "HTML コメントに気になる記述",
        "HTML コメントにパスワード・トークン・TODO・デバッグなどの語が含まれています。開発時のメモや内部情報が残っていないか確認してください。");
    COOKIE_NO_SAMESITE = ("cookie-no-samesite", Info, "Cookie に SameSite 属性がない",
        "SameSite 属性のない Cookie です（ブラウザの既定は Lax）。");
    CSP_MISSING = ("csp-missing", Info, "Content-Security-Policy がない",
        "HTML レスポンスに CSP がありません。");
    NOSNIFF_MISSING = ("nosniff-missing", Info, "X-Content-Type-Options: nosniff がない",
        "Content-Type の推測（MIME スニッフィング）を止めていません。");
    SERVER_VERSION = ("server-version", Info, "ソフトウェアのバージョンを開示",
        "Server / X-Powered-By などのヘッダにバージョン番号が含まれています。");
    CORS_WILDCARD = ("cors-wildcard", Info, "CORS: すべてのオリジンを許可",
        "Access-Control-Allow-Origin: * です。公開してよいデータか確認してください。");
    PRIVATE_IP = ("private-ip", Info, "プライベート IP アドレスの露出",
        "レスポンスに内部ネットワークの IP アドレスが含まれています。");
    COOKIE_SAMESITE_NONE_INSECURE = ("cookie-samesite-none-insecure", Low, "SameSite=None の Cookie に Secure 属性がない",
        "SameSite=None には Secure 属性が必要です。ブラウザに捨てられるか、別サイトからのリクエストにも平文 HTTP でも送られます。");
    COOKIE_BROAD_DOMAIN = ("cookie-broad-domain", Info, "Cookie の Domain が親ドメイン",
        "Domain 属性で親ドメインを指定した Cookie です。同じドメインのほかのサブドメインにも送られ、そこから読み書きされるおそれがあります。");
    JSON_AS_HTML = ("json-as-html", Low, "JSON を text/html で返している",
        "本文が JSON なのに Content-Type が text/html です。値に HTML が入ると、ブラウザで直接開いたときに XSS になるおそれがあります。");
    INTERNAL_HOST = ("internal-host", Info, "内部ホスト名の露出",
        "レスポンスに .internal / .local / .corp などの内部ネットワークのホスト名が含まれています。");
    JWT_SENSITIVE_CLAIM = ("jwt-sensitive-claim", Low, "JWT に機密らしい項目",
        "JWT のペイロードにパスワードや秘密鍵らしき項目があります。JWT の中身は署名されていても誰でも読めます。");
    JWT_KEY_HEADER = ("jwt-key-header", Info, "JWT のヘッダで検証鍵を指定",
        "JWT のヘッダに jku / x5u / jwk があります。サーバがこの値を信用すると、別の鍵で署名した JWT を受け付けるおそれがあります。");
    GRAPHQL_INTROSPECTION = ("graphql-introspection", Low, "GraphQL のイントロスペクションが有効",
        "GraphQL のスキーマ（__schema）を返しています。API の型・フィールドがすべて分かります。");
    DANGEROUS_METHODS = ("dangerous-methods", Info, "危険な HTTP メソッドを許可",
        "Allow ヘッダに PUT / DELETE / TRACE / WebDAV などのメソッドがあります。実際に使えるか確認してください。");
    API_KEY_EXPOSED = ("api-key-exposed", Info, "API キーの露出",
        "レスポンスに Google の API キーが含まれています。ブラウザで使う公開用のキーなら、使える API やリファラが制限されているか確認してください。");
    REFLECTED_INPUT = ("reflected-input", Info, "入力値の反射",
        "パラメータの値がそのまま HTML に出ています。記号を入れて、エスケープされるか再送信で確認してください。");
    TECH = ("tech", Info, "使われている技術",
        "ヘッダ・Cookie の名前・パス・HTML の特徴から推測した、サーバ・言語・フレームワーク・CMS などです。推測なので外れることもあります。");
}

pub fn check(id: &str) -> Option<&'static Check> {
    CHECKS.iter().copied().find(|c| c.id == id)
}

/// 1 件の検出結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub check: &'static Check,
    /// 何が見つかったか（Cookie 名・一致した文字列など）
    pub detail: String,
}

/// チェックに渡す 1 往復分。Body は Transfer-Encoding を外したもの（Content-Encoding はそのまま）。
pub struct Exchange<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    pub req_head: &'a [u8],
    pub req_body: &'a [u8],
    pub res_head: Option<&'a [u8]>,
    pub res_body: &'a [u8],
}

/// detail に入れる一致箇所の長さの上限
const MAX_SNIPPET: usize = 160;

/// 調べている 1 往復と、そこから先に読み取っておくもの
struct Ctx<'a> {
    exchange: &'a Exchange<'a>,
    https: bool,
    /// リクエストヘッダ
    req_head: Cow<'a, str>,
    /// クエリ・フラグメントを除いたパス
    path: &'a str,
    /// クエリとフォーム（x-www-form-urlencoded）のパラメータ (名前, 値)。URL デコード済み
    params: Vec<(String, String)>,
}

/// レスポンスヘッダから読み取ったもの
struct Response<'a> {
    head: Cow<'a, str>,
    status: u16,
    /// Content-Type（小文字・パラメータなし）
    content_type: String,
    is_html: bool,
    /// 2xx / 3xx
    is_ok: bool,
}

impl<'a> Response<'a> {
    fn parse(head: &'a [u8]) -> Self {
        let text = String::from_utf8_lossy(head);
        let status: u16 = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let content_type = content_type(Some(head)).unwrap_or_default();
        let is_html = content_type == "text/html" || content_type == "application/xhtml+xml";
        Self { head: text, status, content_type, is_html, is_ok: (200..400).contains(&status) }
    }

    fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.head, name)
    }
}

/// 見つけたもの
#[derive(Default)]
struct Found {
    hits: Vec<Hit>,
    /// 調べた JWT。同じ JWT があちこちに出ても 1 回だけ調べる
    seen_jwts: HashSet<String>,
    /// この往復で見つけた技術名（X-Powered-By などの値を同じ技術名にまとめるのに使う）
    seen_techs: Vec<String>,
}

impl Found {
    /// 同じチェック・同じ detail は 1 回だけ。
    fn add(&mut self, check: &'static Check, detail: impl AsRef<str>) {
        let detail = ellipsize(detail.as_ref(), MAX_SNIPPET);
        if !self.hits.iter().any(|h| std::ptr::eq(h.check, check) && h.detail == detail) {
            self.hits.push(Hit { check, detail });
        }
    }
}

/// 1 往復を調べる。同じチェックでも detail が違えば別の Hit になる。
pub fn scan(exchange: &Exchange<'_>) -> Vec<Hit> {
    let req_head = String::from_utf8_lossy(exchange.req_head);
    let params = request::params(exchange, &req_head);
    let ctx = Ctx { exchange, https: exchange.scheme.eq_ignore_ascii_case("https"), req_head, path: path_of(exchange.target), params };
    let mut found = Found::default();
    request::scan(&ctx, &mut found);
    if let Some(head) = exchange.res_head {
        let res = Response::parse(head);
        response_head::scan(&ctx, &res, &mut found);
        response_body::scan(&ctx, &res, &mut found);
    }
    found.hits
}

fn path_of(target: &str) -> &str {
    target.split(['?', '#']).next().unwrap_or(target)
}

/// `max` バイトを超える分を「…」で省略する。
fn ellipsize(s: &str, max: usize) -> String {
    if s.len() <= max { s.to_string() } else { format!("{}…", truncate_str(s, max)) }
}
