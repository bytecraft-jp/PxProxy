//! Intruder の置換計画と実行。組み合わせは送信直前に生成し、全リクエストをメモリに展開しない。

use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use px_store::FlowSource;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use crate::{Origin, ProxyContext, RepeatRequest};

pub const MAX_REQUESTS: usize = 100_000;
pub const MAX_CONCURRENCY: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AttackType {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackType {
    pub const ALL: [Self; 4] = [Self::Sniper, Self::BatteringRam, Self::Pitchfork, Self::ClusterBomb];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sniper => "Sniper",
            Self::BatteringRam => "Battering ram",
            Self::Pitchfork => "Pitchfork",
            Self::ClusterBomb => "Cluster bomb",
        }
    }

    pub fn separate_sets(self) -> bool {
        matches!(self, Self::Pitchfork | Self::ClusterBomb)
    }
}

/// § で囲んだ範囲。範囲は UTF-8 のバイト位置で、マーカー自体も含む。
pub fn positions(text: &str) -> Result<Vec<Range<usize>>, String> {
    let mut marks = text.match_indices('§').map(|(i, _)| i);
    let mut spans = Vec::new();
    while let Some(start) = marks.next() {
        let end = marks.next().ok_or("§ の数が奇数です。置換する範囲を §値§ の形で囲んでください")?;
        spans.push(start..end + '§'.len_utf8());
    }
    Ok(spans)
}

pub fn request_count(kind: AttackType, positions: usize, lengths: &[usize]) -> Result<usize, String> {
    if positions == 0 {
        return Err("置換する値を §値§ の形で囲んでください".into());
    }
    let required = if kind.separate_sets() { positions } else { 1 };
    if lengths.len() != required || lengths.contains(&0) {
        return Err(format!("ペイロードセットを {required} 個指定し、それぞれに値を追加してください"));
    }
    let total = match kind {
        AttackType::Sniper => positions.checked_mul(lengths[0]),
        AttackType::BatteringRam => Some(lengths[0]),
        AttackType::Pitchfork => lengths.iter().copied().min(),
        AttackType::ClusterBomb => lengths.iter().try_fold(1usize, |n, &len| n.checked_mul(len)),
    };
    total
        .filter(|n| *n <= MAX_REQUESTS)
        .ok_or_else(|| format!("送信件数は {MAX_REQUESTS} 件以下にしてください"))
}

#[derive(Clone)]
pub struct AttackPlan {
    origin: Origin,
    template: String,
    spans: Vec<Range<usize>>,
    binary_body: Option<Vec<u8>>,
    payloads: Vec<Vec<String>>,
    kind: AttackType,
    fix_content_length: bool,
    total: usize,
}

pub struct Attempt {
    pub request: RepeatRequest,
    /// 1 から始まる置換位置と、実際に挿入した値。
    pub payloads: Vec<(usize, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackResult {
    /// 1 から始まる送信番号（完了順とは独立）。
    pub number: usize,
    pub payloads: Vec<(usize, String)>,
    pub flow_id: Option<i64>,
    pub status: Option<u16>,
    pub duration_us: i64,
    pub response_len: usize,
    pub error: Option<String>,
}

impl AttackPlan {
    pub fn new(
        origin: Origin,
        template: String,
        binary_body: Option<Vec<u8>>,
        payloads: Vec<Vec<String>>,
        kind: AttackType,
        fix_content_length: bool,
    ) -> Result<Self, String> {
        let spans = positions(&template)?;
        let total = request_count(kind, spans.len(), &payloads.iter().map(Vec::len).collect::<Vec<_>>())?;
        Ok(Self {
            origin,
            template,
            spans,
            binary_body,
            payloads,
            kind,
            fix_content_length,
            total,
        })
    }

    pub fn total(&self) -> usize {
        self.total
    }

    pub fn attempt(&self, index: usize) -> Option<Attempt> {
        if index >= self.total {
            return None;
        }
        let mut replacements: Vec<Option<&str>> = vec![None; self.spans.len()];
        match self.kind {
            AttackType::Sniper => replacements[index / self.payloads[0].len()] = Some(&self.payloads[0][index % self.payloads[0].len()]),
            AttackType::BatteringRam => replacements.fill(Some(&self.payloads[0][index])),
            AttackType::Pitchfork => {
                for (slot, set) in replacements.iter_mut().zip(&self.payloads) {
                    *slot = Some(&set[index]);
                }
            }
            AttackType::ClusterBomb => {
                let mut remainder = index;
                for (slot, set) in replacements.iter_mut().zip(&self.payloads).rev() {
                    *slot = Some(&set[remainder % set.len()]);
                    remainder /= set.len();
                }
            }
        }
        let mut text = String::with_capacity(self.template.len());
        let mut offset = 0;
        let mut payloads = Vec::new();
        for (i, (span, value)) in self.spans.iter().zip(replacements).enumerate() {
            text.push_str(&self.template[offset..span.start]);
            match value {
                Some(value) => {
                    text.push_str(value);
                    payloads.push((i + 1, value.to_string()));
                }
                None => text.push_str(&self.template[span.start + 2..span.end - 2]),
            }
            offset = span.end;
        }
        text.push_str(&self.template[offset..]);
        let (head, body) = split_message(&text);
        Some(Attempt {
            request: RepeatRequest {
                origin: self.origin.clone(),
                head: head.as_bytes().to_vec(),
                body: self.binary_body.clone().unwrap_or_else(|| body.as_bytes().to_vec()),
                fix_content_length: self.fix_content_length,
            },
            payloads,
        })
    }

    /// 中止時は子タスクも止め、その終了を待つ。案件の切り替え前にこの future の完了を待つこと。
    pub async fn run(
        self,
        ctx: Arc<ProxyContext>,
        concurrency: usize,
        interval: Duration,
        mut cancel: watch::Receiver<bool>,
        on_result: impl Fn(AttackResult),
    ) -> Result<(), String> {
        let mut workers = JoinSet::new();
        let mut next = 0;
        let mut next_start = Instant::now();
        let concurrency = concurrency.clamp(1, MAX_CONCURRENCY);
        loop {
            if *cancel.borrow() {
                cancel_workers(&mut workers, &on_result).await;
                return Ok(());
            }
            if next == self.total && workers.is_empty() {
                return Ok(());
            }
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        cancel_workers(&mut workers, &on_result).await;
                        return Ok(());
                    }
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    match joined {
                        Some(Ok(result)) => on_result(result),
                        Some(Err(e)) => {
                            cancel_workers(&mut workers, &on_result).await;
                            return Err(format!("送信処理が異常終了しました: {e}"));
                        }
                        None => {}
                    }
                }
                _ = sleep_until(next_start), if next < self.total && workers.len() < concurrency => {
                    let attempt = self.attempt(next).expect("index is within plan");
                    let ctx = ctx.clone();
                    next += 1;
                    let number = next;
                    workers.spawn(async move {
                        let mut result = AttackResult { number, payloads: attempt.payloads, flow_id: None, status: None, duration_us: 0, response_len: 0, error: None };
                        match ctx.send_recorded(attempt.request, FlowSource::Intruder).await {
                            Ok((flow, id)) => {
                                result.flow_id = id;
                                result.status = flow.status;
                                result.duration_us = flow.duration_us;
                                result.response_len = flow.res_body.len();
                                result.error = flow.error;
                            }
                            Err(e) => result.error = Some(e.to_string()),
                        }
                        result
                    });
                    next_start = Instant::now() + interval;
                }
            }
        }
    }
}

/// 終了済みの結果は取り込み、まだ送信中のタスクだけを中止する。
async fn cancel_workers(workers: &mut JoinSet<AttackResult>, on_result: &impl Fn(AttackResult)) {
    workers.abort_all();
    while let Some(result) = workers.join_next().await {
        if let Ok(result) = result {
            on_result(result);
        }
    }
}

fn split_message(text: &str) -> (&str, &str) {
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        end += line.len();
        if line == "\n" || line == "\r\n" {
            return text.split_at(end);
        }
    }
    (text, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(kind: AttackType, sets: &[&[&str]]) -> AttackPlan {
        AttackPlan::new(
            Origin::parse("http://localhost").unwrap(),
            "GET /?a=§元§&b=§old§ HTTP/1.1\nHost: localhost\n\n".into(),
            None,
            sets.iter().map(|p| p.iter().map(|s| s.to_string()).collect()).collect(),
            kind,
            true,
        )
        .unwrap()
    }

    fn paths(plan: AttackPlan) -> Vec<String> {
        (0..plan.total())
            .map(|i| {
                String::from_utf8(plan.attempt(i).unwrap().request.head)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn four_modes_generate_expected_requests() {
        let p = plan(AttackType::Sniper, &[&["x", "y"]]);
        assert!(p.attempt(4).is_none());
        assert_eq!(p.attempt(2).unwrap().payloads, [(2, "x".into())]);
        assert_eq!(
            paths(p),
            [
                "GET /?a=x&b=old HTTP/1.1",
                "GET /?a=y&b=old HTTP/1.1",
                "GET /?a=元&b=x HTTP/1.1",
                "GET /?a=元&b=y HTTP/1.1"
            ]
        );
        assert_eq!(
            paths(plan(AttackType::BatteringRam, &[&["x", "y"]])),
            ["GET /?a=x&b=x HTTP/1.1", "GET /?a=y&b=y HTTP/1.1"]
        );
        assert_eq!(
            paths(plan(AttackType::Pitchfork, &[&["x", "y", "z"], &["1", "2"]])),
            ["GET /?a=x&b=1 HTTP/1.1", "GET /?a=y&b=2 HTTP/1.1"]
        );
        assert_eq!(
            paths(plan(AttackType::ClusterBomb, &[&["x", "y"], &["1", "2"]])),
            [
                "GET /?a=x&b=1 HTTP/1.1",
                "GET /?a=x&b=2 HTTP/1.1",
                "GET /?a=y&b=1 HTTP/1.1",
                "GET /?a=y&b=2 HTTP/1.1"
            ]
        );
    }

    #[test]
    fn markers_empty_values_and_binary_body() {
        assert!(positions("a§b").is_err());
        assert_eq!(positions("あ§§x§é§").unwrap(), [3..7, 8..14]);
        let mut p = plan(AttackType::BatteringRam, &[&["", "§literal§"]]);
        assert!(String::from_utf8(p.attempt(0).unwrap().request.head).unwrap().contains("a=&b="));
        assert!(
            String::from_utf8(p.attempt(1).unwrap().request.head)
                .unwrap()
                .contains("a=§literal§&b=§literal§")
        );
        p.binary_body = Some(vec![0, 255, 13, 10]);
        assert_eq!(p.attempt(0).unwrap().request.body, [0, 255, 13, 10]);
    }

    #[test]
    fn validates_sets_and_caps_combinations() {
        let make = |template: &str, sets, kind| {
            AttackPlan::new(Origin::parse("http://localhost").unwrap(), template.into(), None, sets, kind, true)
        };
        assert!(make("no positions", vec![vec!["x".into()]], AttackType::Sniper).is_err());
        assert!(make("§x§", vec![vec![]], AttackType::Sniper).is_err());
        assert!(make("§x§§y§", vec![vec!["1".into()]], AttackType::Pitchfork).is_err());
        assert!(make("§x§§y§", vec![vec!["x".into(); 400]; 2], AttackType::ClusterBomb).is_err());
        assert!(make(&"§x§".repeat(100), vec![vec!["x".into(); 2]; 100], AttackType::ClusterBomb).is_err());
    }

    #[test]
    fn body_line_endings_do_not_change_the_header_boundary() {
        let body = "x=§old§\r\n\r\nrest";
        for head in ["POST / HTTP/1.1\nHost: x\n\n", "POST / HTTP/1.1\r\nHost: x\r\n\r\n"] {
            let plan = AttackPlan::new(
                Origin::parse("http://localhost").unwrap(),
                format!("{head}{body}"),
                None,
                vec![vec!["new".into()]],
                AttackType::Sniper,
                true,
            )
            .unwrap();
            let attempt = plan.attempt(0).unwrap();
            assert_eq!(attempt.request.head, head.as_bytes());
            assert_eq!(attempt.request.body, b"x=new\r\n\r\nrest");
        }
    }

    #[tokio::test]
    async fn cancellation_keeps_completed_results_and_drains_workers() {
        let mut workers = JoinSet::new();
        let pending = workers.spawn(std::future::pending::<AttackResult>());
        let completed = workers.spawn(async {
            AttackResult {
                number: 1,
                payloads: vec![],
                flow_id: Some(10),
                status: Some(200),
                duration_us: 1000,
                response_len: 2,
                error: None,
            }
        });
        while !completed.is_finished() {
            tokio::task::yield_now().await;
        }
        let results = std::cell::RefCell::new(Vec::new());
        cancel_workers(&mut workers, &|result| results.borrow_mut().push(result)).await;
        assert!(workers.is_empty() && pending.is_finished());
        let results = results.into_inner();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].flow_id, Some(10));
    }
}
