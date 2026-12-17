//! 通信と本文の保存・削除。トランザクションの確定は呼び出し元で行う。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, Transaction, params};

use crate::{
    EDITED_REQUEST, EDITED_RESPONSE, NewFlow, Result, TRUNCATED_REQUEST, TRUNCATED_RESPONSE, body_store, classify, content_type,
};

pub(super) fn insert_flow(tx: &Transaction<'_>, bodies_dir: &Path, id: i64, f: &NewFlow) -> Result<()> {
    let req_body = body_store::put(tx, bodies_dir, &f.req_body)?;
    let res_body = body_store::put(tx, bodies_dir, &f.res_body)?;
    let ct = content_type(f.res_head.as_deref());
    let orig_req_body = match &f.orig_request {
        Some((_, b)) => body_store::put(tx, bodies_dir, b)?,
        None => None,
    };
    let orig_res_body = match &f.orig_response {
        Some((_, b)) => body_store::put(tx, bodies_dir, b)?,
        None => None,
    };
    let edited = (f.orig_request.is_some() as u8 * EDITED_REQUEST) | (f.orig_response.is_some() as u8 * EDITED_RESPONSE);
    let truncated =
        (f.req_body_total.is_some() as u8 * TRUNCATED_REQUEST) | (f.res_body_total.is_some() as u8 * TRUNCATED_RESPONSE);
    let kind = classify(&f.target, &f.req_head, ct.as_deref());
    let t = f.timing.as_ref();
    tx.prepare_cached(
        "INSERT INTO flows(id, source, started_at, duration_us, scheme, host, port, method, target,
                           status, req_head, req_body, req_body_len, res_head, res_body, res_body_len, error,
                           kind, content_type, edited, orig_req_head, orig_req_body, orig_res_head, orig_res_body, truncated,
                           t_blocked, t_dns, t_connect, t_tls, t_send, t_wait, t_receive)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                 ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)",
    )?
    .execute(params![
        id,
        f.source as u8,
        f.started_at_us,
        f.duration_us,
        f.scheme,
        f.host,
        f.port,
        f.method,
        f.target,
        f.status,
        f.req_head,
        req_body.as_ref().map(|h| &h[..]),
        f.req_body_total.map_or(f.req_body.len() as i64, |n| n as i64),
        f.res_head,
        res_body.as_ref().map(|h| &h[..]),
        f.res_body_total.map_or(f.res_body.len() as i64, |n| n as i64),
        f.error,
        kind as u8,
        ct,
        edited,
        f.orig_request.as_ref().map(|(h, _)| h),
        orig_req_body.as_ref().map(|h| &h[..]),
        f.orig_response.as_ref().map(|(h, _)| h),
        orig_res_body.as_ref().map(|h| &h[..]),
        truncated,
        t.map(|t| t.blocked_us),
        t.and_then(|t| t.dns_us),
        t.and_then(|t| t.connect_us),
        t.and_then(|t| t.tls_us),
        t.map(|t| t.send_us),
        t.map(|t| t.wait_us),
        t.map(|t| t.receive_us),
    ])?;
    Ok(())
}

/// フローと、それに付いた WebSocket のメッセージ・検出を消す。参照していた Body のハッシュを返す。
pub(super) fn delete_flow(tx: &Transaction<'_>, id: i64) -> Result<Vec<Vec<u8>>> {
    type Blob = Option<Vec<u8>>;
    let hashes: Option<[Blob; 4]> = tx
        .prepare_cached("SELECT req_body, res_body, orig_req_body, orig_res_body FROM flows WHERE id = ?1")?
        .query_row([id], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
        .optional()?;
    let Some(hashes) = hashes else { return Ok(Vec::new()) };
    tx.prepare_cached("DELETE FROM flows WHERE id = ?1")?.execute([id])?;
    tx.prepare_cached("DELETE FROM ws_messages WHERE flow_id = ?1")?.execute([id])?;
    tx.prepare_cached("DELETE FROM findings WHERE flow_id = ?1")?.execute([id])?;
    Ok(hashes.into_iter().flatten().collect())
}

/// `candidates` のうち、どのフローからも参照されなくなった Body を消す。消すべきファイルのパスを返す。
/// Body の列には索引が無いので、候補ごとに探さず、参照中のハッシュを 1 回の走査で集める。
pub(super) fn remove_orphans(tx: &Transaction<'_>, bodies_dir: &Path, candidates: HashSet<Vec<u8>>) -> Result<Vec<PathBuf>> {
    let mut used: HashSet<Vec<u8>> = HashSet::new();
    {
        let mut st = tx.prepare("SELECT req_body, res_body, orig_req_body, orig_res_body FROM flows")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            for i in 0..4 {
                if let Some(h) = r.get::<_, Option<Vec<u8>>>(i)?
                    && candidates.contains(&h)
                {
                    used.insert(h);
                }
            }
        }
    }
    let mut files = Vec::new();
    for hash in candidates.difference(&used) {
        files.extend(body_store::remove(tx, bodies_dir, hash)?);
    }
    Ok(files)
}
