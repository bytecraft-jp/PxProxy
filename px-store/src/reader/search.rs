//! ログの差分検索と、同じ本文を繰り返し展開しないためのキャッシュ。

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use regex::bytes::Regex as BytesRegex;
use rusqlite::params_from_iter;
use rusqlite::types::Value;

use super::{Filter, Reader, SearchIn};
use crate::content_encoding::decode_content;
use crate::headers::header_value;
use crate::{Result, StoreError, body_store};

/// 本文検索で 1 回に読み出す行数
const CONTENT_BATCH: usize = 256;

/// `Reader::scan_after` の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// 条件に一致した ID（昇順）
    pub ids: Vec<i64>,
    /// この ID まで調べた。次はこれより後から調べる
    pub upto: i64,
    /// 記録済みのものは調べ終えた。false なら時間切れで続きがある
    pub complete: bool,
}

// Reader ごとに解凍済みの本文を保持。小さい本文が大量にある場合も上限を設ける。
type CacheKey = (Vec<u8>, String);

#[derive(Default)]
pub(super) struct DecodedCache {
    entries: HashMap<CacheKey, Vec<u8>>,
    order: VecDeque<CacheKey>,
    bytes: usize,
}

impl DecodedCache {
    fn insert(&mut self, key: CacheKey, data: Vec<u8>) {
        const LIMIT: usize = 32 * 1024 * 1024;
        if data.capacity() > LIMIT / 4 || key.1.len() > 128 {
            return;
        }
        while self.bytes + data.capacity() > LIMIT || self.order.len() >= 1024 {
            let oldest = self.order.pop_front().unwrap();
            self.bytes -= self.entries.remove(&oldest).unwrap().capacity();
        }
        self.bytes += data.capacity();
        self.order.push_back(key.clone());
        self.entries.insert(key, data);
    }
}

impl Reader {
    /// `after` より大きい ID を昇順で返す（差分取得用）。本文検索があれば全件を調べ終えるまで戻らない。
    pub fn ids_after(&self, after: i64, filter: &Filter) -> Result<Vec<i64>> {
        Ok(self.scan_after(after, filter, None)?.ids)
    }

    /// `after` より大きい ID のうち条件に一致するものを昇順で返す。
    /// 本文検索（`Filter::content`）は Body を読んで展開するので、`deadline` を過ぎたらそこで切り上げ、
    /// 続きは `Scan::upto` から調べ直せるようにする（少なくとも 1 件は進める）。
    pub fn scan_after(&self, after: i64, filter: &Filter, deadline: Option<Instant>) -> Result<Scan> {
        if let Some(e) = filter.error() {
            return Err(StoreError::Invalid(e));
        }
        let (cond, values) = filter.where_clause();
        let end = self.max_id()?.max(after);
        let cond = format!(" AND id <= ?{}{cond}", values.len() + 2);
        let with_after = |after: i64| {
            let mut v = values.clone();
            v.insert(0, Value::Integer(after));
            v.push(Value::Integer(end));
            v
        };
        if !filter.content.is_active() {
            let mut st = self.conn.prepare_cached(&format!("SELECT id FROM flows WHERE id > ?1{cond} ORDER BY id"))?;
            let ids =
                st.query_map(params_from_iter(with_after(after)), |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
            let upto = end;
            return Ok(Scan { ids, upto, complete: true });
        }

        let re = filter.content.compile().map_err(|e| StoreError::Invalid(e.to_string()))?;
        let target = filter.content.target;
        let sql = format!(
            "SELECT id, req_head, req_body, res_head, res_body FROM flows WHERE id > ?1{cond} ORDER BY id LIMIT {CONTENT_BATCH}"
        );
        type Blob = Option<Vec<u8>>;
        let mut scan = Scan { ids: Vec::new(), upto: after, complete: false };
        loop {
            let rows: Vec<(i64, Vec<u8>, Blob, Blob, Blob)> = self
                .conn
                .prepare_cached(&sql)?
                .query_map(params_from_iter(with_after(scan.upto)), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let n = rows.len();
            for (id, req_head, req_body, res_head, res_body) in rows {
                if scan.upto > after && deadline.is_some_and(|d| Instant::now() >= d) {
                    return Ok(scan);
                }
                let hit = (target != SearchIn::Response && self.message_matches(&re, Some(&req_head), req_body))
                    || (target != SearchIn::Request && self.message_matches(&re, res_head.as_deref(), res_body));
                if hit {
                    scan.ids.push(id);
                }
                scan.upto = id;
            }
            if n < CONTENT_BATCH {
                scan.upto = end;
                scan.complete = true;
                return Ok(scan);
            }
        }
    }

    /// ヘッダか Body（Content-Encoding を展開したもの）が `re` に一致するか。Body が読めなければヘッダだけ見る。
    fn message_matches(&self, re: &BytesRegex, head: Option<&[u8]>, body_hash: Option<Vec<u8>>) -> bool {
        let Some(head) = head else { return false };
        if re.is_match(head) {
            return true;
        }
        let Some(hash) = body_hash else { return false };
        let encoding = header_value(&String::from_utf8_lossy(head), "content-encoding").unwrap_or_default().to_ascii_lowercase();
        let key = (hash, encoding);
        if let Some(decoded) = self.decoded.borrow().entries.get(&key) {
            return re.is_match(decoded);
        }
        let body = match body_store::get_by_hash(&self.conn, &self.bodies_dir, &key.0) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("search: body unreadable: {e}");
                return false;
            }
        };
        let decoded = if key.1.is_empty() { None } else { decode_content(&key.1, &body).ok().flatten() };
        let cache = decoded.is_some() || body.len() > body_store::INLINE_THRESHOLD;
        let data = decoded.unwrap_or(body);
        let hit = re.is_match(&data);
        if cache {
            self.decoded.borrow_mut().insert(key, data);
        }
        hit
    }
}
