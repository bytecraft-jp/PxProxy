//! 権限チェック。記録した通信を別の利用者（未ログインを含む）の認証情報で送り直し、元の認証情報での応答と比べる。
//! 送るのは診断対象に設定したホストだけ。更新系のメソッドは許可したときだけ送り、ログアウト・削除らしい通信は送らない。

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use px_store::codec::url_decode;
use px_store::{FlowSource, NewFlow};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::request_edit::{remove_header, set_header};
use crate::response_analysis::{decoded_body, similarity};
use crate::settings::CompiledSettings;
use crate::{Origin, OutgoingRequest, ProxyContext};

/// 本文の一致率（%）がこれ以上なら、元の利用者と同じ応答とみなす
const SAME: u8 = 90;
/// これ以上なら、一部が同じ応答とみなす
const PARTIAL: u8 = 50;

/// 送ると利用者のセッションやデータが失われそうな通信
static DESTRUCTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)log[-_]?(?:out|off)|sign[-_]?(?:out|off)|delete|remove|destroy|erase|purge|withdraw|unsubscribe|deactivate|ログアウト|削除|退会").expect("valid")
});

/// 置き換える前に必ず除く認証情報
const CREDENTIAL_HEADERS: [&str; 2] = ["Cookie", "Authorization"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessCheckSettings {
    /// GET / HEAD / OPTIONS 以外も送る（DELETE は送らない）
    pub allow_updates: bool,
    pub interval_ms: u64,
    pub identities: Vec<Identity>,
}

impl Default for AccessCheckSettings {
    fn default() -> Self {
        Self {
            allow_updates: false,
            interval_ms: 200,
            identities: vec![Identity { enabled: true, name: "未ログイン".into(), headers: String::new() }],
        }
    }
}

/// 送り直すときの利用者。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Identity {
    pub enabled: bool,
    pub name: String,
    /// 認証情報のヘッダ（1 行に 1 つ、`Cookie: …` の形）。空なら未ログイン
    pub headers: String,
}

impl Default for Identity {
    fn default() -> Self {
        Self { enabled: true, name: String::new(), headers: String::new() }
    }
}

impl Identity {
    fn header_list(&self) -> impl Iterator<Item = (&str, &str)> {
        self.headers.lines().filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim(), v.trim())).filter(|(n, _)| !n.is_empty())
    }

    /// 書式の誤り（画面に出す）。
    pub fn error(&self) -> Option<String> {
        self.headers
            .lines()
            .find(|l| !l.trim().is_empty() && l.split_once(':').is_none_or(|(n, _)| n.trim().is_empty() || n.trim().contains(' ')))
            .map(|l| format!("「ヘッダ名: 値」の形で書いてください: {}", px_store::truncate_str(l.trim(), 60)))
    }
}

/// 送り直す通信。
#[derive(Clone)]
pub struct AccessTarget {
    pub flow_id: i64,
    pub origin: Origin,
    pub method: String,
    pub target: String,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// 元の利用者と同じ応答
    Same,
    /// 一部が同じ応答
    Partial,
    /// 2xx だが内容が違う
    Different,
    /// 2xx 以外
    Denied,
    /// 元の認証情報でも 2xx にならない、または通信エラー
    Unknown,
    /// 安全のため送らなかった
    Skipped,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Same => "同じ応答",
            Self::Partial => "一部が同じ",
            Self::Different => "違う応答",
            Self::Denied => "拒否",
            Self::Unknown => "判定できない",
            Self::Skipped => "送信せず",
        }
    }

    pub fn needs_review(self) -> bool {
        matches!(self, Self::Same | Self::Partial)
    }
}

/// 1 つの通信を 1 人の利用者で送り直した結果。
#[derive(Debug, Clone)]
pub struct AccessResult {
    /// 元にした通信
    pub source_flow: i64,
    pub method: String,
    pub url: String,
    pub identity: String,
    pub verdict: Verdict,
    /// 元の認証情報で送り直した結果（記録した ID とステータス）
    pub base: (Option<i64>, Option<u16>),
    pub sent: (Option<i64>, Option<u16>),
    /// 本文の一致率（%）
    pub similarity: Option<u8>,
    /// 判定の理由（送らなかった理由・エラー）
    pub note: String,
}

/// 送ってはいけない理由。送ってよければ None。
pub fn skip_reason(t: &AccessTarget, settings: &CompiledSettings) -> Option<&'static str> {
    if !settings.source.scope.has_include() {
        return Some("診断対象が未設定");
    }
    if !settings.in_scope(&t.origin.host, &t.target) {
        return Some("診断対象外");
    }
    let method = t.method.to_ascii_uppercase();
    if method == "DELETE" {
        return Some("DELETE は送らない");
    }
    let decoded = |s: &[u8]| String::from_utf8_lossy(&url_decode(s)).into_owned();
    if DESTRUCTIVE.is_match(&decoded(t.target.as_bytes())) || DESTRUCTIVE.is_match(&decoded(&t.body)) {
        return Some("ログアウト・削除の可能性");
    }
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") && !settings.source.access_check.allow_updates {
        return Some("更新系のメソッド");
    }
    None
}

/// 元の認証情報を、`identity` のものに置き換える。`names` は利用者ごとに変わるヘッダすべて。
fn with_identity(t: &AccessTarget, identity: Option<&Identity>, names: &[String]) -> OutgoingRequest {
    let mut head = t.head.clone();
    if let Some(identity) = identity
        && let Ok(mut text) = String::from_utf8(t.head.clone())
    {
        for name in names {
            remove_header(&mut text, name);
        }
        for (name, value) in identity.header_list() {
            set_header(&mut text, name, value);
        }
        head = text.into_bytes();
    }
    OutgoingRequest { origin: t.origin.clone(), head, body: t.body.clone(), fix_content_length: true }
}

type Sent = std::result::Result<(NewFlow, Option<i64>), String>;

fn verdict(base: &Sent, sent: &Sent) -> (Verdict, Option<u8>, String) {
    let ok = |s: Option<u16>| s.is_some_and(|s| (200..300).contains(&s));
    let (base, sent) = match (base, sent) {
        (Err(e), _) | (_, Err(e)) => return (Verdict::Unknown, None, e.clone()),
        (Ok(b), Ok(s)) => (&b.0, &s.0),
    };
    if let Some(e) = base.error.as_ref().or(sent.error.as_ref()) {
        return (Verdict::Unknown, None, e.clone());
    }
    let similar = similarity(&decoded_body(base), &decoded_body(sent));
    if !ok(base.status) {
        return (Verdict::Unknown, Some(similar), "元の認証情報でも 2xx になりません（期限切れの可能性）".into());
    }
    let verdict = match similar {
        _ if !ok(sent.status) => Verdict::Denied,
        SAME.. => Verdict::Same,
        PARTIAL.. => Verdict::Partial,
        _ => Verdict::Different,
    };
    (verdict, Some(similar), String::new())
}

/// 1 件ずつ順に送る。通信ごとに、まず元の認証情報で送り直し、続けて有効な利用者ごとに送る。
pub async fn run(ctx: Arc<ProxyContext>, targets: Vec<AccessTarget>, mut cancel: watch::Receiver<bool>, on_result: impl Fn(AccessResult)) {
    tokio::select! {
        biased;
        _ = cancel.wait_for(|c| *c) => {}
        _ = send_all(&ctx, targets, on_result) => {}
    }
}

async fn send_all(ctx: &ProxyContext, targets: Vec<AccessTarget>, on_result: impl Fn(AccessResult)) {
    let settings = ctx.settings();
    let config = &settings.source.access_check;
    let identities: Vec<&Identity> = config.identities.iter().filter(|i| i.enabled && i.error().is_none()).collect();
    let names: Vec<String> = CREDENTIAL_HEADERS
        .into_iter()
        .map(String::from)
        .chain(identities.iter().flat_map(|i| i.header_list().map(|(n, _)| n.to_string())))
        .collect();
    let interval = Duration::from_millis(config.interval_ms.min(60_000));
    for t in targets {
        let result = |identity: &str, verdict, note: String| AccessResult {
            source_flow: t.flow_id,
            method: t.method.clone(),
            url: format!("{}{}", t.origin, t.target),
            identity: identity.into(),
            verdict,
            base: (None, None),
            sent: (None, None),
            similarity: None,
            note,
        };
        if let Some(reason) = skip_reason(&t, &settings) {
            on_result(result("", Verdict::Skipped, reason.into()));
            continue;
        }
        let send = async |identity: Option<&Identity>| -> Sent {
            let sent = ctx.send_and_record(with_identity(&t, identity, &names), FlowSource::AccessCheck).await;
            sleep(interval).await;
            sent.map_err(|e| e.to_string())
        };
        let summary = |s: &Sent| s.as_ref().map_or((None, None), |(f, id)| (*id, f.status));
        let base = send(None).await;
        for identity in &identities {
            let sent = send(Some(identity)).await;
            let (verdict, similarity, note) = verdict(&base, &sent);
            on_result(AccessResult { base: summary(&base), sent: summary(&sent), similarity, ..result(&identity.name, verdict, note) });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProjectSettings, ScopeRule};

    fn target(method: &str, path: &str, body: &str) -> AccessTarget {
        AccessTarget {
            flow_id: 1,
            origin: Origin::parse("https://app.test").unwrap(),
            method: method.into(),
            target: path.into(),
            head: format!("{method} {path} HTTP/1.1\r\nHost: app.test\r\nCookie: sid=a\r\nAuthorization: Bearer a\r\nX-Key: a\r\n\r\n").into_bytes(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn only_safe_requests_in_the_configured_scope_are_sent() {
        let mut s = ProjectSettings::default();
        let reason = |t: AccessTarget, s: &ProjectSettings| skip_reason(&t, &CompiledSettings::compile(s.clone()).0);
        assert_eq!(reason(target("GET", "/", ""), &s), Some("診断対象が未設定"), "診断対象が空なら、どこにも送らない");
        s.scope.include.push(ScopeRule { host: "other.test".into(), ..Default::default() });
        assert_eq!(reason(target("GET", "/", ""), &s), Some("診断対象外"));
        s.scope.include.push(ScopeRule { host: "app.test".into(), ..Default::default() });
        assert_eq!(reason(target("GET", "/users/1", ""), &s), None);
        assert_eq!(reason(target("POST", "/users/1", "a=1"), &s), Some("更新系のメソッド"));
        s.access_check.allow_updates = true;
        assert_eq!(reason(target("POST", "/users/1", "a=1"), &s), None);
        for t in [
            target("GET", "/logout", ""),
            target("GET", "/users/sign_out", ""),
            target("GET", "/x?action=%64elete", ""),
            target("POST", "/x", "_method=DELETE"),
            target("POST", "/graphql", r#"{"query":"mutation { deleteUser(id: 1) }"}"#),
            target("DELETE", "/users/1", ""),
        ] {
            assert!(reason(t.clone(), &s).is_some(), "{} {}", t.method, t.target);
        }
    }

    #[test]
    fn identity_replaces_every_credential() {
        let names: Vec<String> = ["Cookie", "Authorization", "x-key"].map(String::from).to_vec();
        let head = |i: &Identity| String::from_utf8(with_identity(&target("GET", "/", ""), Some(i), &names).head).unwrap();
        assert_eq!(head(&Identity::default()), "GET / HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let b = Identity { name: "B".into(), headers: "Cookie: sid=b\n\nX-Key: k:1".into(), ..Default::default() };
        assert_eq!(head(&b), "GET / HTTP/1.1\r\nHost: app.test\r\nCookie: sid=b\r\nX-Key: k:1\r\n\r\n");
        assert!(b.error().is_none());
        assert!(Identity { headers: "sid=b".into(), ..Default::default() }.error().is_some());
    }
}
