//! 能動チェック。記録した通信をもとに少量のリクエストを送り、業務ロジック・設定の不備を調べる。
//! 大量送信はしない。送信先は診断対象のホストだけ、更新系は許可したときだけ、ログアウト・削除らしい通信は送らない。
//!
//! - レース（同時実行制御）: 同じリクエストを少数だけ同時に送り、応答が割れるかを見る。
//! - 連番 ID（IDOR）: URL・パラメータの数値を少しずらし、他人の資源が見えるかを見る。
//! - 隠しファイル: 固定のチェックリストにあるパスだけを GET する。
//! - 記号 / 別表記: 各パラメータに少数の記号・別表記を入れ、反射やフィルタのすり抜けを見る。
//! - 入力値の解釈: SQL・テンプレート・コマンド・パスなどとして処理されていないかを、固定の少数の値で見る。
//! - 値の改ざん: 金額・数量・権限・ID らしい値を変えて、受け付けられるかを見る。

mod inject;
mod points;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use px_store::{FlowSource, NewFlow};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::access_check::{AccessTarget, skip_reason};
use crate::response_analysis::{decoded_body, find_reflection, full_text, similarity};
use crate::settings::CompiledSettings;
use crate::{Origin, OutgoingRequest, ProxyContext};

pub use inject::Probe;
use points::{Location, Point, Value, points};

/// 1 回のチェックで送る最大の通信数（暴発を防ぐ安全弁）
pub const MAX_REQUESTS: usize = 2000;
/// レースで同時に送れる最大数
pub const MAX_RACE: usize = 50;
/// 連番 ID でずらせる最大の範囲（±）
pub const MAX_ID_RANGE: i64 = 25;
/// 1 つの通信で調べるパラメータの最大数
const MAX_PARAMS: usize = 40;
/// 本文の一致率がこれ以上なら「同じ」とみなす
const SAME: u8 = 90;

/// チェックの種類と、その設定。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckKind {
    /// 同じリクエストを `count` 回だけ同時に送る
    Race { count: usize },
    /// URL・パラメータの数値を ±`range` ずらす
    SequentialId { range: i64 },
    /// チェックリストのパスを GET する
    HiddenPaths { paths: Vec<String> },
    /// 各パラメータに記号を入れて反射・エラーを見る
    Symbols,
    /// 各パラメータに別表記を入れてフィルタのすり抜けを見る
    Encoding,
    /// 各パラメータの値が、SQL・テンプレートなどとして処理されていないかを見る
    Injection { probes: Vec<Probe> },
    /// 金額・権限・ID らしい値を変えて送る
    Tamper,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConfig {
    pub kind: CheckKind,
    /// 更新系メソッド（GET/HEAD/OPTIONS 以外。DELETE は常に除く）も送る
    pub allow_updates: bool,
    pub interval_ms: u64,
}

/// 判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// 要確認（人が見るべき兆候）
    Interesting,
    /// 問題なさそう
    Normal,
    /// 判定できない（元が 2xx でない・通信エラーなど）
    Unknown,
    /// 安全のため送らなかった
    Skipped,
}

impl Finding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Interesting => "要確認",
            Self::Normal => "問題なさそう",
            Self::Unknown => "判定できない",
            Self::Skipped => "送信せず",
        }
    }

    pub fn needs_review(self) -> bool {
        matches!(self, Self::Interesting)
    }
}

/// 1 行の結果。
#[derive(Debug, Clone)]
pub struct CheckRow {
    /// 元にした通信
    pub source_flow: i64,
    /// 何を試したか
    pub label: String,
    pub url: String,
    /// 送って記録した通信の ID
    pub flow_id: Option<i64>,
    pub status: Option<u16>,
    pub finding: Finding,
    pub detail: String,
}

type Sent = Result<(NewFlow, Option<i64>), String>;

/// 送ってはいけない理由。共通の判定（診断対象・DELETE・ログアウト / 削除）に加え、更新系はこのチェックで許可したときだけ送る。
pub fn blocked(t: &AccessTarget, settings: &CompiledSettings, allow_updates: bool) -> Option<&'static str> {
    let method = t.method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") && !allow_updates {
        return Some("更新系のメソッド（許可していません）");
    }
    match skip_reason(t, settings) {
        Some("更新系のメソッド") => None,
        other => other,
    }
}

fn ok_2xx(status: Option<u16>) -> bool {
    status.is_some_and(|s| (200..300).contains(&s))
}

fn body_of(sent: &Sent) -> Option<String> {
    match sent {
        Ok((f, _)) if f.error.is_none() => Some(decoded_body(f)),
        _ => None,
    }
}

impl ProxyContext {
    async fn send_check(&self, req: OutgoingRequest, interval: Duration) -> Sent {
        let sent = self.send_and_record(req, FlowSource::Check).await.map_err(|e| e.to_string());
        sleep(interval).await;
        sent
    }
}

/// チェックを実行する。中止されたら途中で止める。
pub async fn run(ctx: Arc<ProxyContext>, targets: Vec<AccessTarget>, config: CheckConfig, mut cancel: watch::Receiver<bool>, on_row: impl Fn(CheckRow)) {
    tokio::select! {
        biased;
        _ = cancel.wait_for(|c| *c) => {}
        _ = dispatch(&ctx, targets, &config, &on_row) => {}
    }
}

async fn dispatch(ctx: &Arc<ProxyContext>, targets: Vec<AccessTarget>, config: &CheckConfig, on_row: &impl Fn(CheckRow)) {
    let interval = Duration::from_millis(config.interval_ms.min(60_000));
    let allow = config.allow_updates;
    let mut sent = 0usize;
    match &config.kind {
        CheckKind::HiddenPaths { paths } => hidden_paths(ctx, &targets, paths, interval, &mut sent, on_row).await,
        CheckKind::Race { count } => {
            for t in &targets {
                if sent >= MAX_REQUESTS {
                    break;
                }
                race(ctx, t, (*count).clamp(2, MAX_RACE), allow, interval, &mut sent, on_row).await;
            }
        }
        kind => {
            for t in &targets {
                if sent >= MAX_REQUESTS {
                    break;
                }
                if let Some(reason) = blocked(t, &ctx.settings(), allow) {
                    on_row(row(t, t.target.clone(), Finding::Skipped, reason.into(), None));
                    continue;
                }
                match kind {
                    CheckKind::SequentialId { range } => sequential_id(ctx, t, *range, interval, &mut sent, on_row).await,
                    CheckKind::Symbols => char_probe(ctx, t, false, interval, &mut sent, on_row).await,
                    CheckKind::Encoding => char_probe(ctx, t, true, interval, &mut sent, on_row).await,
                    CheckKind::Injection { probes } => inject::injection(ctx, t, probes, interval, &mut sent, on_row).await,
                    CheckKind::Tamper => inject::tamper(ctx, t, interval, &mut sent, on_row).await,
                    _ => {}
                }
            }
        }
    }
    if sent >= MAX_REQUESTS {
        let detail = format!("送信の上限（{MAX_REQUESTS} 件）に達しました。残りは調べていません。通信を分けて実行してください");
        on_row(CheckRow { source_flow: 0, label: "上限".into(), url: String::new(), flow_id: None, status: None, finding: Finding::Skipped, detail });
    }
}

fn row(t: &AccessTarget, label: String, finding: Finding, detail: String, sent: Option<&Sent>) -> CheckRow {
    let (flow_id, status) = match sent {
        Some(Ok((f, id))) => (*id, f.status),
        _ => (None, None),
    };
    CheckRow { source_flow: t.flow_id, label, url: format!("{}{}", t.origin, t.target), flow_id, status, finding, detail }
}

// ---- レース -----------------------------------------------------------------

async fn race(ctx: &Arc<ProxyContext>, t: &AccessTarget, count: usize, allow: bool, interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    if let Some(reason) = blocked(t, &ctx.settings(), allow) {
        on_row(row(t, format!("{} を同時に{count}回", t.method), Finding::Skipped, reason.into(), None));
        return;
    }
    let req = OutgoingRequest { origin: t.origin.clone(), head: t.head.clone(), body: t.body.clone(), fix_content_length: true };
    let mut set = JoinSet::new();
    for _ in 0..count {
        let (ctx2, req2) = (Arc::clone(ctx), req.clone());
        set.spawn(async move { ctx2.send_and_record(req2, FlowSource::Check).await.map_err(|e| e.to_string()) });
    }
    *sent += count;
    let mut outcomes: Vec<(Option<u16>, Option<i64>, Option<String>)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(result) = joined {
            let (status, id, body) = match &result {
                Ok((f, id)) => (f.status, *id, body_of(&result).filter(|_| f.error.is_none())),
                Err(_) => (None, None, None),
            };
            outcomes.push((status, id, body));
        }
    }
    sleep(interval).await;
    // 2xx が複数、または応答が割れたら要確認（原子性の問題の候補）
    let ok = outcomes.iter().filter(|(s, ..)| ok_2xx(*s)).count();
    let distinct: BTreeSet<_> = outcomes.iter().map(|(s, _, b)| (*s, b.as_ref().map(|b| b.len()))).collect();
    let (finding, note) = if ok >= 2 {
        (Finding::Interesting, format!("{ok}/{count} 件が 2xx。重複して成功していないか確認してください"))
    } else if distinct.len() > 1 {
        (Finding::Interesting, format!("応答が {} 種類に割れました", distinct.len()))
    } else {
        (Finding::Normal, "応答はそろっています".into())
    };
    let status = outcomes.iter().find_map(|(s, ..)| *s);
    let flow_id = outcomes.iter().find_map(|(_, id, _)| *id);
    on_row(CheckRow {
        source_flow: t.flow_id,
        label: format!("{} を同時に{count}回", t.method),
        url: format!("{}{}", t.origin, t.target),
        flow_id,
        status,
        finding,
        detail: note,
    });
}

// ---- 連番 ID ----------------------------------------------------------------

/// URL とパラメータの中の数値の位置（バイト範囲）を返す。
fn numeric_spans(text: &str) -> Vec<std::ops::Range<usize>> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            // 前後が英字なら ID ではなくハッシュ等とみなして飛ばす
            let before_alpha = start > 0 && bytes[start - 1].is_ascii_alphabetic();
            let after_alpha = i < bytes.len() && bytes[i].is_ascii_alphabetic();
            if !before_alpha && !after_alpha {
                spans.push(start..i);
            }
        } else {
            i += 1;
        }
    }
    spans
}

async fn sequential_id(ctx: &ProxyContext, t: &AccessTarget, range: i64, interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    let range = range.clamp(1, MAX_ID_RANGE);
    // 基準（元のリクエストを送り直したもの）
    let base = ctx.send_check(request_from(t, &t.target, &t.body), interval).await;
    *sent += 1;
    let base_body = body_of(&base);
    if !ok_2xx(base.as_ref().ok().and_then(|(f, _)| f.status)) {
        on_row(row(t, "連番 ID".into(), Finding::Unknown, "元のリクエストが 2xx ではありません（期限切れ・権限なしの可能性）".into(), Some(&base)));
        return;
    }
    let spans = numeric_spans(&t.target);
    if spans.is_empty() {
        on_row(row(t, "連番 ID".into(), Finding::Unknown, "URL に数値の ID が見つかりません".into(), None));
        return;
    }
    // 最も右側（末尾に近い）の数値だけを対象にする（親パスの数値を避ける）
    let span = spans.last().expect("not empty").clone();
    let original: i64 = t.target[span.clone()].parse().unwrap_or(0);
    for delta in neighbors(range) {
        if *sent >= MAX_REQUESTS {
            break;
        }
        let Some(value) = original.checked_add(delta).filter(|v| *v >= 0) else { continue };
        let mut target = t.target.clone();
        target.replace_range(span.clone(), &value.to_string());
        let sent_result = ctx.send_check(request_from(t, &target, &t.body), interval).await;
        *sent += 1;
        let (finding, note) = judge_id(&sent_result, base_body.as_deref());
        on_row(CheckRow {
            source_flow: t.flow_id,
            label: format!("ID {original} → {value}"),
            url: format!("{}{}", t.origin, target),
            flow_id: sent_result.as_ref().ok().and_then(|(_, id)| *id),
            status: sent_result.as_ref().ok().and_then(|(f, _)| f.status),
            finding,
            detail: note,
        });
    }
}

fn judge_id(sent: &Sent, base_body: Option<&str>) -> (Finding, String) {
    let Ok((flow, _)) = sent else { return (Finding::Unknown, "通信エラー".into()) };
    if let Some(e) = &flow.error {
        return (Finding::Unknown, e.clone());
    }
    if !ok_2xx(flow.status) {
        return (Finding::Normal, format!("{} でアクセスできません（適切）", flow.status.unwrap_or(0)));
    }
    match base_body {
        Some(base) => {
            let s = similarity(base, &decoded_body(flow));
            if s >= SAME {
                (Finding::Normal, format!("2xx だが元とほぼ同じ応答（一致率 {s}%）"))
            } else {
                (Finding::Interesting, format!("2xx で別の内容が返りました（一致率 {s}%）。他人の資源が見えていないか確認してください"))
            }
        }
        None => (Finding::Interesting, "2xx で応答がありました。内容を確認してください".into()),
    }
}

/// 0 を除く、絶対値の小さい順の差分（-1, 1, -2, 2, …）。
fn neighbors(range: i64) -> Vec<i64> {
    (1..=range).flat_map(|n| [-n, n]).collect()
}

// ---- 隠しファイル -----------------------------------------------------------

async fn hidden_paths(ctx: &ProxyContext, targets: &[AccessTarget], paths: &[String], interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    // 対象のホスト（重複を除く）
    let mut origins: Vec<Origin> = Vec::new();
    for t in targets {
        if !origins.contains(&t.origin) {
            origins.push(t.origin.clone());
        }
    }
    let settings = ctx.settings();
    for origin in &origins {
        for raw in paths {
            if *sent >= MAX_REQUESTS {
                return;
            }
            let path = raw.trim();
            if path.is_empty() || path.starts_with('#') {
                continue;
            }
            let target = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
            let probe = AccessTarget {
                flow_id: 0,
                origin: origin.clone(),
                method: "GET".into(),
                target: target.clone(),
                head: format!("GET {target} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.host).into_bytes(),
                body: Vec::new(),
            };
            if let Some(reason) = blocked(&probe, &settings, false) {
                on_row(row(&probe, target, Finding::Skipped, reason.into(), None));
                continue;
            }
            let sent_result = ctx.send_check(request_from(&probe, &target, &[]), interval).await;
            *sent += 1;
            let (finding, note) = judge_path(&sent_result);
            on_row(CheckRow {
                source_flow: 0,
                url: format!("{origin}{target}"),
                label: target,
                flow_id: sent_result.as_ref().ok().and_then(|(_, id)| *id),
                status: sent_result.as_ref().ok().and_then(|(f, _)| f.status),
                finding,
                detail: note,
            });
        }
    }
}

fn judge_path(sent: &Sent) -> (Finding, String) {
    let Ok((flow, _)) = sent else { return (Finding::Unknown, "通信エラー".into()) };
    if let Some(e) = &flow.error {
        return (Finding::Unknown, e.clone());
    }
    match flow.status {
        Some(s) if (200..300).contains(&s) => (Finding::Interesting, format!("{s} で存在します（{} bytes）。公開してよいか確認してください", flow.res_body.len())),
        Some(s @ (401 | 403)) => (Finding::Interesting, format!("{s}（存在する可能性があります）")),
        Some(s) => (Finding::Normal, format!("{s}")),
        None => (Finding::Unknown, "応答なし".into()),
    }
}

// ---- パラメータ -------------------------------------------------------------

/// 調べるパラメータ。無いとき・多すぎて一部を省いたときは、その旨を結果に出す。
fn checked_points(t: &AccessTarget, on_row: &impl Fn(CheckRow), wanted: impl Fn(&Point) -> bool) -> Vec<Point> {
    let mut list = points(&t.head, &t.body);
    list.retain(wanted);
    if list.is_empty() {
        on_row(row(t, "パラメータ".into(), Finding::Unknown, "調べるパラメータがありません".into(), None));
    }
    if list.len() > MAX_PARAMS {
        let names: Vec<_> = list[MAX_PARAMS..].iter().map(|p| p.name.as_str()).collect();
        let note = format!("パラメータが多いため、{} 個は調べていません: {}", names.len(), names.join(", "));
        on_row(row(t, "パラメータ".into(), Finding::Unknown, note, None));
        list.truncate(MAX_PARAMS);
    }
    list
}

async fn send_point(ctx: &ProxyContext, t: &AccessTarget, point: &Point, value: Value<'_>, interval: Duration) -> Sent {
    let (head, body) = point.replace(&t.head, &t.body, value);
    ctx.send_check(OutgoingRequest { origin: t.origin.clone(), head, body, fix_content_length: true }, interval).await
}

fn point_row(t: &AccessTarget, point: &Point, how: &str, finding: Finding, detail: String, sent: &Sent) -> CheckRow {
    let how = if how.is_empty() { String::new() } else { format!("（{how}）") };
    row(t, format!("{} {}{how}", point.location.label(), point.name), finding, detail, Some(sent))
}

/// 処理が途中で失敗したときに出る文言。
const ERROR_WORDS: [&str; 16] = [
    "sql syntax", "error in your sql", "syntax error at or near", "unclosed quotation mark", "quoted string not properly terminated",
    "unrecognized token", "sqlstate", "sqlite_error", "sqlite error", "ora-0", "psql:", "unterminated", "stack trace", "traceback", "exception", "warning:",
];

/// 基準の応答に無い、エラーらしい文言。
fn new_error(flow: &NewFlow, base: Option<&NewFlow>) -> Option<&'static str> {
    let lower = |f: &NewFlow| full_text(f, &decoded_body(f)).to_lowercase();
    let (text, base) = (lower(flow), base.map(lower).unwrap_or_default());
    ERROR_WORDS.into_iter().find(|w| text.contains(w) && !base.contains(w))
}

// ---- 記号 / 別表記 ----------------------------------------------------------

/// 調べる記号。反射すると危ないもの。
const SYMBOL_MARKER: &str = "pxz9'\"<>";
/// 別表記で調べる印（`<` を含む）。
const ENCODE_RAW: &str = "<pxz9>";

async fn char_probe(ctx: &ProxyContext, t: &AccessTarget, encoding: bool, interval: Duration, sent: &mut usize, on_row: &impl Fn(CheckRow)) {
    let list = checked_points(t, on_row, |p| !p.is_bool());
    if list.is_empty() {
        return;
    }
    let base = ctx.send_check(request_from(t, &t.target, &t.body), interval).await;
    *sent += 1;
    let base = base.as_ref().ok().map(|(f, _)| f).filter(|f| f.error.is_none());
    for point in &list {
        let variants = if encoding { encodings(point.location) } else { vec![("", Value::Text(SYMBOL_MARKER))] };
        for (how, value) in variants {
            if *sent >= MAX_REQUESTS {
                return;
            }
            let sent_result = send_point(ctx, t, point, value, interval).await;
            *sent += 1;
            let (finding, note) = if encoding { judge_encoding(&sent_result, how) } else { judge_symbol(&sent_result, base) };
            on_row(point_row(t, point, how, finding, note, &sent_result));
        }
    }
}

fn judge_symbol(sent: &Sent, base: Option<&NewFlow>) -> (Finding, String) {
    let Ok((flow, _)) = sent else { return (Finding::Unknown, "通信エラー".into()) };
    if let Some(e) = &flow.error {
        return (Finding::Unknown, e.clone());
    }
    if let Some((reflection, _)) = find_reflection(&decoded_body(flow), SYMBOL_MARKER)
        && !reflection.raw.is_empty()
    {
        return (Finding::Interesting, format!("記号 {} がそのまま反射しました（エスケープ漏れの候補）", reflection.raw));
    }
    if let Some(word) = new_error(flow, base) {
        return (Finding::Interesting, format!("記号を入れると「{word}」が現れました（エラー誘発の候補）"));
    }
    (Finding::Normal, "そのままの反射・新しいエラーはありません".into())
}

fn judge_encoding(sent: &Sent, how: &str) -> (Finding, String) {
    let Ok((flow, _)) = sent else { return (Finding::Unknown, "通信エラー".into()) };
    if let Some(e) = &flow.error {
        return (Finding::Unknown, e.clone());
    }
    if let Some((reflection, _)) = find_reflection(&decoded_body(flow), ENCODE_RAW)
        && reflection.raw.contains('<')
    {
        let note = if how == "素" { "記号 < がそのまま反射しました（エスケープ漏れの候補）".to_string() } else { format!("{how}で入れた記号が、応答では素の < に戻って現れました（フィルタのすり抜けの候補）") };
        return (Finding::Interesting, note);
    }
    (Finding::Normal, format!("{how}: 素の記号としては反射しません"))
}

/// `ENCODE_RAW` の別表記。サーバがフィルタやエスケープの後でもう一度デコード・正規化すると、素の記号に戻る。
/// 値はサーバの最初のデコードの後に残る形で考える（Query の「URL エンコード」は、線の上では二重エンコード）。
fn encodings(location: Location) -> Vec<(&'static str, Value<'static>)> {
    let mut out = vec![
        ("素", Value::Text(ENCODE_RAW)),
        ("全角", Value::Text("＜pxz9＞")),
        (if matches!(location, Location::Query | Location::Form) { "二重エンコード" } else { "URL エンコード" }, Value::Text("%3Cpxz9%3E")),
    ];
    if matches!(location, Location::Query | Location::Form) {
        // UTF-8 として不正な 2 バイトの `<` `>`。古いデコーダは素の記号に戻す
        out.push(("冗長な UTF-8", Value::Raw("%C0%BCpxz9%C0%BE")));
    }
    out
}

/// `target`・`body` を差し替えた、元の通信と同じ宛先・ヘッダのリクエスト。
fn request_from(t: &AccessTarget, target: &str, body: &[u8]) -> OutgoingRequest {
    let mut head = String::from_utf8_lossy(&t.head).into_owned();
    if let Some(end) = head.find('\n') {
        let line = &head[..end];
        let mut parts = line.splitn(3, ' ');
        if let (Some(method), Some(_old), Some(version)) = (parts.next(), parts.next(), parts.next()) {
            let rest = head[end..].to_string();
            head = format!("{method} {target} {version}{rest}");
        }
    }
    OutgoingRequest { origin: t.origin.clone(), head: head.into_bytes(), body: body.to_vec(), fix_content_length: true }
}
