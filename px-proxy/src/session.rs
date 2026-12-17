//! 再送信・連続送信のセッション維持。固定ヘッダの差し替え、トークンの取り直し、ログアウトの検知と再ログインを行う。
//! 対象は `SessionSettings::hosts` に書いたホストだけ。プロキシを通るブラウザの通信は変えない。

use std::collections::{BTreeMap, HashMap};

use parking_lot::Mutex;
use px_store::{FlowSource, NewFlow};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::http1::split_head_body;
use crate::request_edit::{replace_parameter, set_cookie, set_header};
use crate::response_analysis::{decoded_body, full_text};
use crate::settings::{CompiledSettings, glob_matches, parse_host_list};
use crate::{Origin, OutgoingRequest, ProxyContext, Result};

/// ログインの失敗がこの回数続いたら、自動の再ログインを止める（アカウントのロックを避ける）
pub const MAX_LOGIN_FAILURES: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSettings {
    pub enabled: bool,
    /// 対象のホスト（空白・改行区切りのワイルドカード）。空ならどこにも適用しない
    pub hosts: String,
    pub repeater: bool,
    pub intruder: bool,
    /// 応答（ヘッダと Body）がこの正規表現に一致したら、ログアウトしたとみなす
    pub logged_out: String,
    /// 送信のたびに先に送り、トークンを取るリクエスト。空なら直前の応答から取る
    pub token_page: SessionRequest,
    /// ログインし直すときに、上から順に送るリクエスト
    pub login: Vec<SessionRequest>,
    pub headers: Vec<HeaderRule>,
    pub tokens: Vec<TokenRule>,
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: String::new(),
            repeater: false,
            intruder: true,
            logged_out: String::new(),
            token_page: SessionRequest::default(),
            login: Vec::new(),
            headers: Vec::new(),
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    pub origin: String,
    /// ヘッドと Body（改行は LF でもよい）
    pub text: String,
}

impl SessionRequest {
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }

    fn request(&self) -> Option<OutgoingRequest> {
        if self.is_empty() {
            return None;
        }
        let (head, body) = split_head_body(&self.text);
        Some(OutgoingRequest {
            origin: Origin::parse(&self.origin)?,
            head: head.as_bytes().to_vec(),
            body: body.as_bytes().to_vec(),
            fix_content_length: true,
        })
    }
}

/// ヘッダの差し替え。無ければ足す。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeaderRule {
    pub enabled: bool,
    pub name: String,
    pub value: String,
}

impl Default for HeaderRule {
    fn default() -> Self {
        Self { enabled: true, name: String::new(), value: String::new() }
    }
}

/// 応答から取った値で、同じ名前のパラメータ・ヘッダ・Cookie を差し替える。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TokenRule {
    pub enabled: bool,
    pub name: String,
    /// 値を取り出す正規表現。`()` があれば最初のグループ。空なら `name` の input・meta から取る
    pub extract: String,
}

impl Default for TokenRule {
    fn default() -> Self {
        Self { enabled: true, name: String::new(), extract: String::new() }
    }
}

impl TokenRule {
    fn compile(&self) -> std::result::Result<Vec<Regex>, String> {
        let name = regex::escape(self.name.trim());
        let patterns = match self.extract.trim() {
            "" => vec![
                format!(r#"(?i)<(?:input|meta)\b[^>]*\bname\s*=\s*["']?{name}["'\s][^>]*\b(?:value|content)\s*=\s*["']([^"']*)["']"#),
                format!(r#"(?i)<(?:input|meta)\b[^>]*\b(?:value|content)\s*=\s*["']([^"']*)["'][^>]*\bname\s*=\s*["']?{name}["'\s/>]"#),
            ],
            s => vec![s.to_string()],
        };
        patterns.iter().map(|p| Regex::new(p).map_err(|e| format!("トークン「{}」の正規表現が不正です: {e}", self.name))).collect()
    }
}

/// 判定用にコンパイル済みの設定。
#[derive(Debug, Default)]
pub(crate) struct CompiledSession {
    hosts: Vec<String>,
    logged_out: Option<Regex>,
    tokens: Vec<(String, Vec<Regex>)>,
}

impl SessionSettings {
    /// 不正な条件は無視し、理由を返す。
    pub(crate) fn compile(&self) -> (CompiledSession, Vec<String>) {
        let mut errors = Vec::new();
        let logged_out = match self.logged_out.trim() {
            "" => None,
            p => Regex::new(p).map_err(|e| errors.push(format!("ログアウトの判定の正規表現が不正です: {e}"))).ok(),
        };
        let mut tokens = Vec::new();
        for t in self.tokens.iter().filter(|t| t.enabled && !t.name.trim().is_empty()) {
            match t.compile() {
                Ok(re) => tokens.push((t.name.trim().to_string(), re)),
                Err(e) => errors.push(e),
            }
        }
        (CompiledSession { hosts: parse_host_list(&self.hosts), logged_out, tokens }, errors)
    }

    /// 設定の誤り（画面に出す）。
    pub fn errors(&self) -> Vec<String> {
        let mut errors = self.compile().1;
        if self.enabled && parse_host_list(&self.hosts).is_empty() {
            errors.push("対象のホストを入力してください（空のあいだは適用しません）".into());
        }
        for r in self.login.iter().chain([&self.token_page]).filter(|r| !r.is_empty()) {
            if Origin::parse(&r.origin).is_none() {
                errors.push(format!("宛先は https://host:port の形で指定してください: {}", r.origin));
            }
        }
        errors
    }
}

/// 応答から取った値など、送信の間で引き継ぐ状態。
#[derive(Default)]
pub(crate) struct SessionState {
    values: Mutex<SessionValues>,
    /// 同時に複数のログインをしない
    login: tokio::sync::Mutex<()>,
    /// 1 回だけ使えるトークンのために、取得と送信を 1 組ずつ行う
    serial: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct SessionValues {
    cookies: BTreeMap<String, String>,
    tokens: HashMap<String, String>,
    /// ログインし直した回数
    logins: u64,
    /// ログインし直しても戻らなかった回数（戻れば 0 にする）
    failures: u32,
}

impl SessionState {
    pub(crate) fn reset(&self) {
        *self.values.lock() = SessionValues::default();
    }

    /// 応答の Set-Cookie を取り込む。空の値と期限切れは削除とみなす。
    fn take_cookies(&self, flow: &NewFlow) {
        let head = String::from_utf8_lossy(flow.res_head.as_deref().unwrap_or_default()).into_owned();
        let mut values = self.values.lock();
        for line in head.lines().skip(1) {
            let Some((n, v)) = line.split_once(':') else { continue };
            if !n.trim().eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = v.split(';');
            let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else { continue };
            let expired = parts.any(|a| a.trim().eq_ignore_ascii_case("max-age=0"));
            if value.trim().is_empty() || expired {
                values.cookies.remove(name.trim());
            } else {
                values.cookies.insert(name.trim().into(), value.trim().into());
            }
        }
    }

    fn take_tokens(&self, session: &CompiledSession, flow: &NewFlow) {
        if session.tokens.is_empty() || flow.status.is_none() {
            return;
        }
        let text = full_text(flow, &decoded_body(flow));
        for (name, patterns) in &session.tokens {
            let found = patterns.iter().find_map(|re| re.captures(&text)).and_then(|c| c.get(1).or_else(|| c.get(0)));
            if let Some(m) = found {
                self.values.lock().tokens.insert(name.clone(), unescape_token(m.as_str()));
            }
        }
    }

    /// 引き継いだ値と固定ヘッダを入れる。`payloads` のどれかを含む値は、検査の値なので上書きしない。
    fn apply(&self, settings: &SessionSettings, req: &mut OutgoingRequest, payloads: &[String]) {
        let Ok(mut head) = String::from_utf8(req.head.clone()) else { return };
        let keep = |v: &str| payloads.iter().any(|p| if p.is_empty() { v.is_empty() } else { v.contains(p.as_str()) });
        for h in settings.headers.iter().filter(|h| h.enabled && !h.name.trim().is_empty()) {
            if !px_store::header_value(&head, h.name.trim()).is_some_and(keep) {
                set_header(&mut head, h.name.trim(), &h.value);
            }
        }
        let values = self.values.lock();
        for (name, value) in &values.cookies {
            set_cookie(&mut head, name, value, keep);
        }
        for (name, value) in &values.tokens {
            if replace_parameter(&mut head, &mut req.body, name, value, keep) {
                req.fix_content_length = true;
            }
        }
        req.head = head.into_bytes();
    }
}

/// HTML の属性に入れるためのエスケープのうち、トークンに現れるものを戻す。
fn unescape_token(s: &str) -> String {
    let mut out = s.to_string();
    for (code, c) in [("43", "+"), ("x2b", "+"), ("x2B", "+"), ("61", "="), ("x3d", "="), ("x3D", "="), ("47", "/"), ("x2f", "/"), ("x2F", "/")] {
        out = out.replace(&format!("&#{code};"), c);
    }
    out.replace("&amp;", "&")
}

impl CompiledSession {
    fn is_logged_out(&self, flow: &NewFlow) -> bool {
        let Some(re) = &self.logged_out else { return false };
        flow.status.is_some() && re.is_match(&full_text(flow, &decoded_body(flow)))
    }

    fn matches_host(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.hosts.iter().any(|h| glob_matches(h, &host))
    }
}

impl ProxyContext {
    /// セッション維持の設定に従って送る。対象外なら `send_and_record` と同じ。
    /// `payloads` は検査のために入れた値で、トークンなどで上書きしない。
    pub async fn send_with_session(&self, req: OutgoingRequest, source: FlowSource, payloads: &[String]) -> Result<(NewFlow, Option<i64>)> {
        let compiled = self.settings();
        let (settings, session) = (&compiled.source.session, &compiled.session);
        let used = match source {
            FlowSource::Repeater => settings.repeater,
            FlowSource::Intruder => settings.intruder,
            _ => false,
        };
        if !settings.enabled || !used || !session.matches_host(&req.origin.host) {
            return self.send_and_record(req, source).await;
        }
        let state = &self.session;
        let _serial = if settings.token_page.is_empty() { None } else { Some(state.serial.lock().await) };
        let mut logged_in_again = false;
        loop {
            let logins = state.values.lock().logins;
            if let Some(page) = settings.token_page.request() {
                let page = self.send_session_request(page, source, &compiled).await?;
                if !logged_in_again && session.is_logged_out(&page) {
                    logged_in_again = true;
                    if self.login(&compiled, source, logins).await {
                        continue;
                    }
                }
            }
            let mut attempt = req.clone();
            state.apply(settings, &mut attempt, payloads);
            let sent = self.send_and_record(attempt, source).await?;
            state.take_tokens(session, &sent.0);
            if !session.is_logged_out(&sent.0) {
                state.values.lock().failures = 0;
                return Ok(sent);
            }
            if logged_in_again {
                state.values.lock().failures += 1;
                return Ok(sent);
            }
            logged_in_again = true;
            if !self.login(&compiled, source, logins).await {
                return Ok(sent);
            }
        }
    }

    /// ログインやトークンの取得のリクエストを送り、Cookie とトークンを取り込む。
    async fn send_session_request(&self, mut req: OutgoingRequest, source: FlowSource, compiled: &CompiledSettings) -> Result<NewFlow> {
        // 別のホスト（SSO など）へは、対象のホストの Cookie・ヘッダを送らない
        let same_host = compiled.session.matches_host(&req.origin.host);
        if same_host {
            self.session.apply(&compiled.source.session, &mut req, &[]);
        }
        let flow = self.send_and_record(req, source).await?.0;
        if same_host {
            self.session.take_cookies(&flow);
        }
        self.session.take_tokens(&compiled.session, &flow);
        Ok(flow)
    }

    /// ログインし直す。`seen` の後に他の送信が済ませていれば何もしない。送り直す価値があれば true。
    async fn login(&self, compiled: &CompiledSettings, source: FlowSource, seen: u64) -> bool {
        let state = &self.session;
        let _login = state.login.lock().await;
        {
            let values = state.values.lock();
            if values.failures >= MAX_LOGIN_FAILURES {
                return false;
            }
            if values.logins != seen {
                return true;
            }
        }
        let requests: Vec<_> = compiled.source.session.login.iter().filter(|r| !r.is_empty()).collect();
        if requests.is_empty() {
            return false;
        }
        for r in requests {
            let sent = match r.request() {
                Some(req) => self.send_session_request(req, source, compiled).await.is_ok_and(|f| f.error.is_none()),
                None => false,
            };
            if !sent {
                state.values.lock().failures += 1;
                return false;
            }
        }
        state.values.lock().logins += 1;
        true
    }

    /// 失敗の回数を忘れ、再ログインをもう一度許す。
    pub fn allow_relogin(&self) {
        self.session.values.lock().failures = 0;
    }

    /// 再ログインの失敗が続いて止めているか。
    pub fn relogin_stopped(&self) -> bool {
        self.session.values.lock().failures >= MAX_LOGIN_FAILURES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(name: &str, extract: &str, html: &str) -> Option<String> {
        let rule = TokenRule { name: name.into(), extract: extract.into(), ..Default::default() };
        rule.compile().unwrap().iter().find_map(|re| Some(re.captures(html)?.get(1)?.as_str().to_string()))
    }

    #[test]
    fn finds_tokens_in_hidden_inputs_and_meta() {
        assert_eq!(token("csrf", "", r#"<input type="hidden" name="csrf" value="abc">"#).as_deref(), Some("abc"));
        assert_eq!(token("csrf", "", r#"<input value='x=' type=hidden name=csrf>"#).as_deref(), Some("x="));
        assert_eq!(token("csrf-token", "", r#"<meta name="csrf-token" content="m">"#).as_deref(), Some("m"));
        assert_eq!(token("csrf", "", r#"<input name="csrf2" value="abc">"#), None);
        assert_eq!(token("t", r#""t":"(\w+)""#, r#"{"t":"v1"}"#).as_deref(), Some("v1"));
        assert_eq!(unescape_token(&["a&#", "x2B;b&#", "61;"].concat()), "a+b=");
    }

    #[test]
    fn settings_errors_are_reported() {
        let mut s = SessionSettings { enabled: true, logged_out: "(".into(), ..Default::default() };
        assert_eq!(s.errors().len(), 2, "{:?}", s.errors());
        s.logged_out.clear();
        s.hosts = "*.a.test".into();
        assert!(s.errors().is_empty());
        s.login.push(SessionRequest { origin: "ftp://x".into(), text: "GET / HTTP/1.1".into() });
        assert_eq!(s.errors().len(), 1);
    }
}
