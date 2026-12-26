//! 入力値の解釈と、値の改ざん。どちらも固定の少数の値だけを送り、応答の変化から候補を出す。
//!
//! - 入力値の解釈: 入れた値がデータではなく SQL・テンプレート・コマンド・パスなどとして処理されていないか。
//!   データの取り出しや変更はせず、計算の結果・元と同じ応答に戻るか・公開ファイルの中身で判定する。
//! - 値の改ざん: 金額・数量・権限・ID らしい値を変えて、サーバが受け付けるか。

use std::sync::LazyLock;
use std::time::Duration;

use px_store::{NewFlow, header_value};
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::points::{Location, Point, Value};
use super::{CheckRow, Finding, MAX_REQUESTS, SAME, Sent, checked_points, new_error, ok_2xx, point_row, request_from, row, send_point};
use crate::access_check::AccessTarget;
use crate::response_analysis::{decoded_body, find_reflection, similarity};
use crate::ProxyContext;

/// 計算させる式と、その答え。式のまま反射しただけでは答えは現れない。
const PRODUCT: &str = "892001";
const EXPRESSION: &str = "pxz{{913*977}}z${913*977}z<%=913*977%>z#{913*977}z@(913*977)";
/// sh と cmd.exe のどちらでも、計算の結果を表示するだけのコマンド
const COMMAND: &str = "&set /a 913*977&echo $((913*977))";
/// 実在しないことが決まっているドメイン（RFC 2606）。リダイレクトは追わないので通信も起きない
const REDIRECT_HOST: &str = "pxproxy.invalid";
const HEADER_NAME: &str = "X-Pxz-Check";

static PASSWD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"root:[^:\n]*:0:0:").expect("valid regex"));
static WIN_INI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\[(?:fonts|extensions|mci extensions)\]").expect("valid regex"));

/// 入力値の解釈で調べる項目。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Probe {
    Sql,
    Expression,
    Command,
    Path,
    Redirect,
    Header,
}

impl Probe {
    pub const ALL: [Probe; 6] = [Probe::Sql, Probe::Expression, Probe::Command, Probe::Path, Probe::Redirect, Probe::Header];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sql => "SQL",
            Self::Expression => "テンプレート式",
            Self::Command => "OS コマンド",
            Self::Path => "ファイルのパス",
            Self::Redirect => "転送先",
            Self::Header => "応答ヘッダ",
        }
    }

    pub fn help(self) -> &'static str {
        match self {
            Self::Sql => "引用符でエラーになるか、値を式（5-0）や文字列の連結に書き換えても元と同じ応答になるか",
            Self::Expression => "{{913*977}} などの式が、計算された結果で返るか",
            Self::Command => "計算して表示するだけのコマンドの結果が返るか（結果が応答に出ない場合は分かりません）",
            Self::Path => "ファイル名らしいパラメータだけ。../ で OS の公開ファイル（/etc/passwd・win.ini）が読めるか",
            Self::Redirect => "URL らしいパラメータだけ。Location が外部のドメインに向くか",
            Self::Header => "改行を入れて、応答に別のヘッダを足せるか（Query と form）",
        }
    }

    fn applies_to(self, p: &Point) -> bool {
        match self {
            Self::Path => has_word(&p.name, &["file", "filename", "path", "page", "template", "tpl", "doc", "document", "dir", "folder", "include", "image", "img", "download", "lang", "view", "src"]) || p.value.contains('/') || has_extension(&p.value),
            Self::Redirect => {
                has_word(&p.name, &["url", "uri", "redirect", "return", "next", "dest", "destination", "goto", "continue", "callback", "back", "ref", "to"]) || p.value.starts_with('/') || p.value.starts_with("http")
            }
            Self::Header => matches!(p.location, Location::Query | Location::Form),
            _ => true,
        }
    }
}

fn has_extension(value: &str) -> bool {
    value.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && (2..=5).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric()) && ext.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// `items[].unitPrice`・`unit_price` を、最後の名前の単語（unit, price）に分ける。
fn words(name: &str) -> Vec<String> {
    let last = name.rsplit('.').next().unwrap_or(name);
    let mut out = vec![String::new()];
    let mut lower = false;
    for c in last.chars() {
        if !c.is_alphanumeric() || c.is_uppercase() && lower {
            out.push(String::new());
        }
        if c.is_alphanumeric() {
            out.last_mut().expect("not empty").extend(c.to_lowercase());
        }
        lower = c.is_lowercase();
    }
    out.retain(|w| !w.is_empty());
    out
}

fn has_word(name: &str, list: &[&str]) -> bool {
    words(name).iter().any(|w| list.contains(&w.as_str()))
}

/// 元のリクエストを 2 回送った応答。2 回の差を、毎回変わる分とみなす。
struct Base {
    flow: NewFlow,
    body: String,
    /// 2 回の応答の一致率
    noise: u8,
}

impl Base {
    /// 本文の一致率。差し替えた値がそのまま表示されただけの違いは数えない。
    fn similarity(&self, flow: &NewFlow, sent: &str, original: &str) -> u8 {
        let body = decoded_body(flow);
        let plain = similarity(&self.body, &body);
        // 短い値（0 や -1）は、関係の無い数字にも一致するので反射とみなさない
        if plain == 100 || sent.chars().count() < 3 {
            return plain;
        }
        let ranges = find_reflection(&body, sent).map(|(_, r)| r).unwrap_or_default();
        let mut text = String::with_capacity(body.len());
        let mut at = 0;
        for r in ranges {
            text.push_str(&body[at..r.start]);
            text.push_str(original);
            at = r.end;
        }
        text.push_str(&body[at..]);
        plain.max(similarity(&self.body, &text))
    }

    fn margin(&self) -> u8 {
        if self.noise == 100 { 0 } else { 2 }
    }

    fn same(&self, flow: &NewFlow, sent: &str, original: &str) -> bool {
        flow.error.is_none() && flow.status == self.flow.status && self.similarity(flow, sent, original) >= self.noise - self.margin()
    }

    fn differs(&self, flow: &NewFlow, sent: &str, original: &str) -> bool {
        flow.status != self.flow.status || self.similarity(flow, sent, original) < self.noise - 2 * self.margin()
    }

    fn broke(&self, flow: &NewFlow) -> Option<String> {
        if let Some(word) = new_error(flow, Some(&self.flow)) {
            return Some(format!("「{word}」が現れました"));
        }
        flow.status.filter(|s| *s >= 500).map(|s| format!("{s} になりました"))
    }
}

/// 1 つの通信を調べる間の、送信の状態。
struct Session<'a> {
    ctx: &'a ProxyContext,
    target: &'a AccessTarget,
    interval: Duration,
    sent: &'a mut usize,
}

impl Session<'_> {
    async fn base(&mut self) -> Result<Base, Box<(String, Sent)>> {
        let mut flows = Vec::new();
        for _ in 0..2 {
            let sent = self.ctx.send_check(request_from(self.target, &self.target.target, &self.target.body), self.interval).await;
            *self.sent += 1;
            match &sent {
                Ok((f, _)) if f.error.is_none() && f.status.is_some_and(|s| s < 400) => flows.push(f.clone()),
                Ok((f, _)) => return Err(Box::new((f.error.clone().unwrap_or_else(|| format!("元のリクエストが {} でした（期限切れ・使用済みの可能性）", f.status.unwrap_or(0))), sent))),
                Err(e) => return Err(Box::new((e.clone(), sent))),
            }
        }
        let flow = flows.swap_remove(0);
        let body = decoded_body(&flow);
        let noise = similarity(&body, &decoded_body(&flows[0]));
        Ok(Base { flow, body, noise })
    }

    async fn send(&mut self, point: &Point, value: Value<'_>) -> Sent {
        *self.sent += 1;
        send_point(self.ctx, self.target, point, value, self.interval).await
    }

    fn full(&self) -> bool {
        *self.sent >= MAX_REQUESTS
    }
}

type Outcome = (Finding, String, Sent);

fn flow_of(sent: &Sent) -> Option<&NewFlow> {
    sent.as_ref().ok().map(|(f, _)| f).filter(|f| f.error.is_none())
}

fn failed(sent: Sent) -> Outcome {
    let note = match &sent {
        Ok((f, _)) => f.error.clone().unwrap_or_else(|| "応答なし".into()),
        Err(e) => e.clone(),
    };
    (Finding::Unknown, note, sent)
}

pub(super) async fn injection(ctx: &ProxyContext, t: &AccessTarget, probes: &[Probe], interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    let points = checked_points(t, on_row, |p| !p.is_bool());
    if points.is_empty() {
        return;
    }
    let mut s = Session { ctx, target: t, interval, sent };
    let base = match s.base().await {
        Ok(base) => base,
        Err(e) => return on_row(row(t, "入力値の解釈".into(), Finding::Unknown, e.0, Some(&e.1))),
    };
    for point in &points {
        for &probe in probes.iter().filter(|p| p.applies_to(point)) {
            if s.full() {
                return;
            }
            let (finding, note, sent) = match probe {
                Probe::Sql => sql(&mut s, &base, point).await,
                Probe::Expression => computed(&mut s, &base, point, EXPRESSION.into(), "式が計算されました（テンプレートとして処理されている候補）").await,
                Probe::Command => computed(&mut s, &base, point, format!("{}{COMMAND}", point.value), "コマンドの計算結果が返りました（OS コマンドとして実行されている候補）").await,
                Probe::Path => path(&mut s, &base, point).await,
                Probe::Redirect => redirect(&mut s, point).await,
                Probe::Header => header(&mut s, point).await,
            };
            on_row(point_row(t, point, probe.label(), finding, note, &sent));
        }
    }
}

async fn sql(s: &mut Session<'_>, base: &Base, point: &Point) -> Outcome {
    let v = point.value.as_str();
    // 応答が毎回大きく変わる画面では、応答の比較による判定はしない
    let comparable = base.noise >= SAME;
    // 数値: 5-0 が 5 と同じ応答で、5-1 が違えば、式として計算されている
    if comparable && v.parse::<i64>().is_ok() {
        let zero = format!("{v}-0");
        let first = s.send(point, Value::Text(&zero)).await;
        if flow_of(&first).is_some_and(|f| base.same(f, &zero, v)) {
            let one = format!("{v}-1");
            let second = s.send(point, Value::Text(&one)).await;
            if flow_of(&second).is_some_and(|f| base.differs(f, &one, v)) {
                return (Finding::Interesting, format!("{zero} は元と同じ応答、{one} は違う応答でした（SQL の式として計算されている候補）"), second);
            }
        }
    }
    let quoted = format!("{v}'");
    let single = s.send(point, Value::Text(&quoted)).await;
    let Some(flow) = flow_of(&single) else { return failed(single) };
    if let Some(what) = base.broke(flow) {
        let doubled = format!("{v}''");
        let double = s.send(point, Value::Text(&doubled)).await;
        let note = match flow_of(&double) {
            Some(f) if base.broke(f).is_none() => format!("' を 1 つ入れると{what}。2 つでは出ません（SQL の構文が壊れている候補）"),
            _ => format!("' を入れると{what}。2 つ入れても変わらないため、SQL 以外の原因も考えられます"),
        };
        return (Finding::Interesting, note, single);
    }
    // 文字列: ' で応答が変わり、連結（ab'||'c など）で元に戻れば、SQL の文字列として処理されている
    let middle = v.char_indices().nth(v.chars().count() / 2).map_or(0, |(i, _)| i);
    if comparable && middle > 0 && base.differs(flow, &quoted, v) {
        for joint in ["'||'", "' '", "'+'"] {
            let joined = format!("{}{joint}{}", &v[..middle], &v[middle..]);
            let sent = s.send(point, Value::Text(&joined)).await;
            if flow_of(&sent).is_some_and(|f| base.same(f, &joined, v)) {
                return (Finding::Interesting, format!("' で応答が変わり、{joined} では元と同じ応答に戻りました（SQL の文字列として連結されている候補）"), sent);
            }
        }
    }
    let note = if comparable { "SQL として解釈された兆候はありません" } else { "エラーは出ません。応答が毎回変わるため、応答の比較はしていません" };
    (Finding::Normal, note.into(), single)
}

async fn computed(s: &mut Session<'_>, base: &Base, point: &Point, payload: String, found: &str) -> Outcome {
    let sent = s.send(point, Value::Text(&payload)).await;
    let Some(flow) = flow_of(&sent) else { return failed(sent) };
    let (finding, note) = if decoded_body(flow).contains(PRODUCT) && !base.body.contains(PRODUCT) {
        (Finding::Interesting, format!("913*977 の答え {PRODUCT} が応答にあります。{found}"))
    } else if let Some(what) = base.broke(flow) {
        (Finding::Interesting, format!("{what}（入力が処理の途中でエラーになっています）"))
    } else {
        (Finding::Normal, "計算された兆候はありません".into())
    };
    (finding, note, sent)
}

async fn path(s: &mut Session<'_>, base: &Base, point: &Point) -> Outcome {
    let up = |step: &str, file: &str| format!("{}{file}", step.repeat(8));
    let mut last = None;
    for (payload, re, name) in [(up("../", "etc/passwd"), &PASSWD_RE, "/etc/passwd"), (up("..\\", "windows\\win.ini"), &WIN_INI_RE, "win.ini")] {
        let sent = s.send(point, Value::Text(&payload)).await;
        let Some(flow) = flow_of(&sent) else { return failed(sent) };
        if re.is_match(&decoded_body(flow)) && !re.is_match(&base.body) {
            return (Finding::Interesting, format!("{name} の内容が返りました（公開フォルダの外が読めています）"), sent);
        }
        last = Some(sent);
    }
    (Finding::Normal, "OS のファイルは返りませんでした".into(), last.expect("sent twice"))
}

async fn redirect(s: &mut Session<'_>, point: &Point) -> Outcome {
    let mut last = None;
    for payload in [format!("https://{REDIRECT_HOST}/"), format!("//{REDIRECT_HOST}/")] {
        let sent = s.send(point, Value::Text(&payload)).await;
        let Some(flow) = flow_of(&sent) else { return failed(sent) };
        let head = String::from_utf8_lossy(flow.res_head.as_deref().unwrap_or_default()).into_owned();
        if header_value(&head, "location").is_some_and(|l| l.trim().starts_with(&payload)) {
            return (Finding::Interesting, format!("Location が {payload} に向きました（外部サイトへ転送できます）"), sent);
        }
        last = Some(sent);
    }
    (Finding::Normal, "外部へは転送されません".into(), last.expect("sent twice"))
}

async fn header(s: &mut Session<'_>, point: &Point) -> Outcome {
    let sent = s.send(point, Value::Text(&format!("pxz\r\n{HEADER_NAME}: 1"))).await;
    let Some(flow) = flow_of(&sent) else { return failed(sent) };
    let head = String::from_utf8_lossy(flow.res_head.as_deref().unwrap_or_default());
    if header_value(&head, HEADER_NAME).is_some() {
        return (Finding::Interesting, format!("応答に {HEADER_NAME} ヘッダが足されました（改行がそのまま出力されています）"), sent);
    }
    (Finding::Normal, "ヘッダは足されません".into(), sent)
}

// ---- 値の改ざん -------------------------------------------------------------

const AMOUNT: &[&str] = &["price", "amount", "total", "subtotal", "qty", "quantity", "count", "num", "point", "points", "discount", "balance", "stock", "fee", "cost", "rate"];
const FLAG: &[&str] = &["admin", "role", "permission", "privilege", "paid", "verified", "approved", "enabled", "active", "premium", "is"];
const OWNER: &[&str] = &["id", "uid", "user", "account", "owner", "customer", "member"];

/// 名前と元の値から、業務上の意味が変わる値を選ぶ。(何を変えたか, 値)
fn tampered(p: &Point) -> Vec<(&'static str, String)> {
    let v = p.value.as_str();
    let flipped = match v {
        "true" => Some("false"),
        "false" => Some("true"),
        "0" => Some("1"),
        "1" => Some("0"),
        _ => None,
    };
    let mut out: Vec<(&'static str, String)> = Vec::new();
    if has_word(&p.name, AMOUNT) && v.parse::<f64>().is_ok() {
        out.extend(["-1", "0", "0.1"].map(|n| ("金額・数量", n.to_string())));
    } else if has_word(&p.name, FLAG) {
        match flipped {
            Some(f) => out.push(("権限・状態", f.into())),
            None if has_word(&p.name, &["role", "permission", "privilege"]) && !p.literal => out.push(("権限・状態", "admin".into())),
            None => {}
        }
    } else if has_word(&p.name, OWNER)
        && let Ok(n) = v.parse::<i64>()
    {
        out.extend([n.checked_sub(1).filter(|n| *n >= 0), n.checked_add(1)].into_iter().flatten().map(|n| ("持ち主・ID", n.to_string())));
    }
    out.retain(|(_, n)| n != v);
    out
}

pub(super) async fn tamper(ctx: &ProxyContext, t: &AccessTarget, interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    let points = checked_points(t, on_row, |p| !tampered(p).is_empty());
    if points.is_empty() {
        return;
    }
    let update = !matches!(t.method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS");
    let mut s = Session { ctx, target: t, interval, sent };
    let base = match s.base().await {
        Ok(base) => base,
        Err(e) => return on_row(row(t, "値の改ざん".into(), Finding::Unknown, e.0, Some(&e.1))),
    };
    for point in &points {
        for (what, value) in tampered(point) {
            if s.full() {
                return;
            }
            let sent = s.send(point, point.same_type(&value)).await;
            let (finding, note) = match flow_of(&sent) {
                Some(f) => judge_tamper(f, &base, &value, &point.value, update),
                None => {
                    let (finding, note, sent) = failed(sent);
                    on_row(point_row(t, point, what, finding, note, &sent));
                    continue;
                }
            };
            on_row(point_row(t, point, what, finding, format!("{} → {value}: {note}", px_store::truncate_str(&point.value, 40)), &sent));
        }
    }
}

fn judge_tamper(flow: &NewFlow, base: &Base, value: &str, original: &str, update: bool) -> (Finding, String) {
    let status = flow.status.unwrap_or(0);
    if status >= 500 {
        return (Finding::Interesting, format!("{status} になりました（入力チェックの漏れの候補）"));
    }
    if status >= 400 {
        return (Finding::Normal, format!("{status} で拒否されました（適切）"));
    }
    if flow.status != base.flow.status {
        return (Finding::Interesting, format!("ステータスが {} から {status} に変わりました。拒否されたか確認してください", base.flow.status.unwrap_or(0)));
    }
    if base.noise >= SAME && base.differs(flow, value, original) {
        return (Finding::Interesting, format!("{status} で元と違う内容が返りました。変えた値が処理に使われていないか確認してください"));
    }
    if update {
        return (Finding::Interesting, format!("{status} で元と同じ応答でした。変えた値が{}か確認してください", if ok_2xx(flow.status) { "登録されていない" } else { "受け付けられていない" }));
    }
    (Finding::Normal, "元と同じ応答でした（値は使われていません）".into())
}

#[cfg(test)]
mod tests {
    use super::super::points::points;
    use super::*;

    fn flow(body: &str) -> NewFlow {
        let target = crate::server::Target { scheme: crate::server::Scheme::Http, host: "a.test".into(), port: 80 };
        let mut f = crate::server::new_flow(&target, 0, "GET", "/".into(), b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(), Vec::new());
        f.status = Some(200);
        f.res_head = Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
        f.res_body = body.as_bytes().to_vec();
        f
    }

    #[test]
    fn ignored_and_reflected_values_are_not_differences() {
        let body = "item 100 yen, 0 left, total 200";
        let base = Base { flow: flow(body), body: body.into(), noise: 100 };
        // サーバが値を無視したときは、応答に同じ数字があっても同じとみなす
        assert!(base.same(&flow(body), "0", "100"));
        assert!(base.differs(&flow("item 0 yen, 0 left, total 0"), "0", "100"));
        let body = "results for apple: none";
        let base = Base { flow: flow(body), body: body.into(), noise: 100 };
        assert!(base.same(&flow("results for ap&#39;||&#39;ple: none"), "ap'||'ple", "apple"));
    }

    #[test]
    fn names_are_split_into_words() {
        assert_eq!(words("items[].unitPrice"), ["unit", "price"]);
        assert_eq!(words("is_admin"), ["is", "admin"]);
        assert_eq!(words("userID"), ["user", "id"]);
        assert!(!has_word("discountry", AMOUNT));
        assert!(has_extension("a.txt") && !has_extension("1.5") && !has_extension("abc"));
    }

    #[test]
    fn only_business_values_are_tampered() {
        let head = b"POST /?user_id=5&q=abc&page=2 HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
        let body = br#"{"unitPrice":100,"role":"user","isAdmin":false,"memo":"x","count":"0"}"#;
        let list: Vec<_> = points(head, body).iter().map(|p| (p.name.clone(), tampered(p).into_iter().map(|(_, v)| v).collect::<Vec<_>>().join(","))).filter(|(_, v)| !v.is_empty()).collect();
        let e = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(list, [e("user_id", "4,6"), e("unitPrice", "-1,0,0.1"), e("role", "admin"), e("isAdmin", "true"), e("count", "-1,0.1")]);
    }
}
