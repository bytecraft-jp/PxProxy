//! 通常の中継、トンネル、再送信で共用する通信記録の生成と計時。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use px_store::{FlowSource, NewFlow, Timing};

use super::target::Target;
use super::upstream::ConnectTiming;

pub(crate) fn now_us() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as i64).unwrap_or(0)
}

/// 所要時間の内訳（受信の時間は記録するときに残りから決める）。
/// `conn` は新しく接続したときの各段階の時間、`send_start` / `sent` / `head` はリクエストを送り始めた・送り終えた・
/// レスポンスのヘッドを受け取った時刻。
pub(crate) fn request_timing(
    started: Instant,
    conn: Option<ConnectTiming>,
    send_start: Instant,
    sent: Instant,
    head: Instant,
) -> Timing {
    let us = |d: Duration| d.as_micros() as i64;
    let setup = conn.map_or(Duration::ZERO, |c| c.total() - c.queued);
    Timing {
        // 接続の空き待ち（queued）もここに入る
        blocked_us: us(send_start.saturating_duration_since(started).saturating_sub(setup)),
        dns_us: conn.map(|c| us(c.dns)),
        connect_us: conn.map(|c| us(c.connect)),
        tls_us: conn.and_then(|c| c.tls).map(us),
        send_us: us(sent.saturating_duration_since(send_start)),
        wait_us: us(head.saturating_duration_since(sent)),
        receive_us: 0,
    }
}

pub(crate) fn new_flow(
    target: &Target,
    started_at_us: i64,
    method: &str,
    path: String,
    req_head: Vec<u8>,
    req_body: Vec<u8>,
) -> NewFlow {
    NewFlow {
        source: FlowSource::Proxy,
        started_at_us,
        duration_us: 0,
        scheme: target.scheme.as_str().into(),
        host: target.host.clone(),
        port: target.port,
        method: method.to_string(),
        target: path,
        status: None,
        req_head,
        req_body,
        res_head: None,
        res_body: Vec::new(),
        error: None,
        orig_request: None,
        orig_response: None,
        req_body_total: None,
        res_body_total: None,
        timing: None,
    }
}
