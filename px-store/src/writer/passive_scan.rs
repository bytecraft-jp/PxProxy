//! パッシブチェックの並列実行、検出の保存、未処理分の再開。

use std::sync::LazyLock;

use rayon::prelude::*;
use rusqlite::{Transaction, params};

use super::{PASSIVE_UPTO, WriterWorker};
use crate::passive::{self, Exchange};
use crate::{FlowSource, NewFlow, Result, body_store, schema};

/// 調べ残しを 1 回に調べるフロー数（記録を待たせすぎないように小分けにする）
const RESCAN_BATCH_SIZE: i64 = 200;
const RESCAN_BODY_BUDGET: usize = 32 * 1024 * 1024;

// 同時に処理するのは writer の 1 バッチだけ。解析待ちの別キューは作らない。
static SCANNERS: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let n = std::thread::available_parallelism().map_or(1, usize::from).saturating_sub(1).clamp(1, 4);
    rayon::ThreadPoolBuilder::new().num_threads(n).thread_name(|i| format!("px-scan-{i}")).build().ok()
});

impl WriterWorker {
    /// 調べ残しのフローを少しだけ調べる。
    pub(super) fn scan_backlog_batch(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        let rows: Vec<(i64, NewFlow)> = {
            let mut st = tx.prepare_cached(
                "SELECT id, source, scheme, host, method, target, req_head, req_body, res_head, res_body
                 FROM flows WHERE id > ?1 ORDER BY id LIMIT ?2",
            )?;
            let mut rows = st.query(params![self.scanned_upto, RESCAN_BATCH_SIZE])?;
            let mut out = Vec::new();
            let mut bytes = 0;
            while let Some(r) = rows.next()? {
                let req_hash: Option<Vec<u8>> = r.get(7)?;
                let res_hash: Option<Vec<u8>> = r.get(9)?;
                let flow = NewFlow {
                    source: FlowSource::from_i64(r.get(1)?),
                    started_at_us: 0,
                    duration_us: 0,
                    scheme: r.get(2)?,
                    host: r.get(3)?,
                    port: 0,
                    method: r.get(4)?,
                    target: r.get(5)?,
                    status: None,
                    req_head: r.get(6)?,
                    req_body: body_store::get(&tx, &self.bodies_dir, req_hash)?,
                    res_head: r.get(8)?,
                    res_body: body_store::get(&tx, &self.bodies_dir, res_hash)?,
                    error: None,
                    orig_request: None,
                    orig_response: None,
                    req_body_total: None,
                    res_body_total: None,
                    timing: None,
                };
                bytes += flow.req_body.len() + flow.res_body.len();
                out.push((r.get(0)?, flow));
                if bytes >= RESCAN_BODY_BUDGET {
                    break;
                }
            }
            out
        };
        let flows: Vec<_> = rows.iter().map(|(_, f)| f).collect();
        for ((id, _), hits) in rows.iter().zip(scan_batch(&flows)) {
            insert_findings(&tx, *id, hits)?;
        }
        self.scanned_upto = match rows.last() {
            Some((id, _)) => *id,
            None => self.max_id,
        };
        schema::meta_set(&tx, PASSIVE_UPTO, self.scanned_upto)?;
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn scan_batch(flows: &[&NewFlow]) -> Vec<Vec<passive::Hit>> {
    if flows.len() > 1
        && let Some(pool) = SCANNERS.as_ref()
    {
        return pool.install(|| flows.par_iter().map(|f| scan_flow(f)).collect());
    }
    flows.iter().map(|f| scan_flow(f)).collect()
}

fn scan_flow(f: &NewFlow) -> Vec<passive::Hit> {
    // パススルーは中身が無く、ダミーサーバは自分で決めた応答なので調べない
    if matches!(f.source, FlowSource::Tunnel | FlowSource::Mock) {
        return Vec::new();
    }
    passive::scan(&Exchange {
        scheme: &f.scheme,
        host: &f.host,
        method: &f.method,
        target: &f.target,
        req_head: &f.req_head,
        req_body: &f.req_body,
        res_head: f.res_head.as_deref(),
        res_body: &f.res_body,
    })
}

pub(super) fn insert_findings(tx: &Transaction<'_>, id: i64, hits: Vec<passive::Hit>) -> Result<()> {
    for h in hits {
        tx.prepare_cached("INSERT INTO findings(flow_id, check_id, severity, detail) VALUES (?1, ?2, ?3, ?4)")?
            .execute(params![id, h.check.id, h.check.severity as u8, h.detail])?;
    }
    Ok(())
}
