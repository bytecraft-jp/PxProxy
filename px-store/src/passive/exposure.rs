//! 見えてはいけないもの（秘密情報・公開すべきでないファイルや画面・デバッグモード）

use std::sync::LazyLock;

use regex::Regex;

use super::{API_KEY_EXPOSED, Ctx, DEBUG_MODE, EXPOSED_FILE, Found, Response, SECRET_EXPOSED};

/// 秘密情報 (種類, 正規表現)
const SECRET_RULES: &[(&str, &str)] = &[
    ("秘密鍵", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS のアクセスキー", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub のトークン", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ("Slack のトークン", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("Slack の Webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("Stripe のシークレットキー", r"\b[sr]k_live_[0-9A-Za-z]{20,}"),
];

static SECRET_RES: LazyLock<Vec<(&'static str, Regex)>> =
    LazyLock::new(|| SECRET_RULES.iter().map(|&(kind, re)| (kind, Regex::new(re).expect("valid regex"))).collect());

static GOOGLE_API_KEY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").expect("valid regex"));

/// .env によくある設定（行頭の `KEY=`）
static ENV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^(?:APP_KEY|DB_PASSWORD|DB_USERNAME|DATABASE_URL|SECRET_KEY|SECRET_KEY_BASE|AWS_SECRET_ACCESS_KEY",
        r"|MAIL_PASSWORD|REDIS_PASSWORD|JWT_SECRET)\s*="
    ))
    .expect("valid regex")
});

/// デバッグ画面 (種類, 正規表現)
const DEBUG_RULES: &[(&str, &str)] = &[
    ("Django（DEBUG = True）", r"you have <code>DEBUG = True</code>"),
    ("Werkzeug のデバッガ", r"Werkzeug Debugger|The debugger caught an exception in your WSGI application"),
    ("Laravel Ignition", r"facade/ignition|laravel-ignition|window\.ignite\("),
    ("Rails の開発用エラー画面", r"Action Controller: Exception caught"),
    ("Symfony のデバッグツールバー", r"\bsf-toolbar\b|\bsfToolbar"),
    ("PHP DebugBar", r"PhpDebugBar\.DebugBar\(|/_debugbar/assets\b"),
    ("Laravel（Debug Mode: Enabled）", r#""Debug Mode"\s*:\s*"Enabled""#),
];

static DEBUG_RES: LazyLock<Vec<(&'static str, Regex)>> =
    LazyLock::new(|| DEBUG_RULES.iter().map(|&(kind, re)| (kind, Regex::new(re).expect("valid regex"))).collect());

/// 本文の種類を問わず読むファイル（application/octet-stream で返ることもある）
pub(super) fn is_plain_file(path: &str) -> bool {
    path.ends_with(".env") || path.contains("/.git/")
}

/// 本文を調べる。
pub(super) fn scan(ctx: &Ctx<'_>, res: &Response<'_>, body: &str, found: &mut Found) {
    for (kind, re) in SECRET_RES.iter() {
        if let Some(m) = re.find(body) {
            found.add(SECRET_EXPOSED, format!("{kind}: {}", mask(m.as_str())));
        }
    }
    if let Some(m) = GOOGLE_API_KEY_RE.find(body) {
        found.add(API_KEY_EXPOSED, format!("Google の API キー: {}", mask(m.as_str())));
    }

    let path = ctx.path;
    let mut file = |kind: &str| found.add(EXPOSED_FILE, format!("{path}（{kind}）"));
    if res.is_ok {
        if body.contains("[core]") && body.contains("repositoryformatversion") {
            file(".git の設定");
        }
        if !res.is_html && ENV_RE.is_match(body) {
            file(".env");
        }
        if body.contains("<title>phpinfo()</title>") || (body.contains("phpinfo()") && body.contains("PHP Version")) {
            file("phpinfo()");
        }
        if body.contains("Apache Server Status for") {
            file("Apache の server-status");
        }
        if res.content_type.contains("json") {
            if body.contains("\"activeProfiles\"") && body.contains("\"propertySources\"") {
                file("Spring Boot Actuator の env");
            } else if path.ends_with("/actuator") && body.contains("\"_links\"") {
                file("Spring Boot Actuator");
            }
        }
    }
    for (kind, re) in DEBUG_RES.iter() {
        if re.is_match(body) {
            found.add(DEBUG_MODE, format!("{path}（{kind}）"));
        }
    }
}

/// 秘密情報は先頭だけ見せる（検出の一覧に値そのものを残さない）。
fn mask(s: &str) -> String {
    if s.starts_with("-----") {
        return s.to_string();
    }
    let keep: String = s.chars().take(8).collect();
    format!("{keep}…（{} 文字）", s.chars().count())
}
