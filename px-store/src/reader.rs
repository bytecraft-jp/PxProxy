//! 案件の読み取り接続と通信の取得。検索と検出結果は各サブモジュールで扱う。

mod filter;
mod findings;
mod search;

use std::cell::RefCell;
use std::path::PathBuf;

use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

pub use filter::{
    ALL_COLORS, ALL_KINDS, ALL_METHODS, ALL_STATUS, ContentQuery, Filter, MethodClass, NO_COLOR, SearchIn, SiteFilter,
    StatusClass,
};
pub use search::Scan;
use search::DecodedCache;
use crate::{FlowDetail, FlowKind, FlowSource, FlowSummary, RowColor, Result, Severity, Timing, WsMessage, body_store, schema};

/// 診断対象の判定に使う SQL 関数名
const SCOPE_FN: &str = "px_in_scope";
/// 正規表現の照合に使う SQL 関数名 `px_regexp(パターン, 値)`（大文字小文字無視）
const REGEXP_FN: &str = "px_regexp";

/// サイトマップ用の 1 行（接続先とパス）。
#[derive(Debug, Clone)]
pub struct SiteRow {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
}

/// サイトマップの画面ツリー用の 1 行（HTML と XHR の通信）。
#[derive(Debug, Clone)]
pub struct PageRow {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    pub status: Option<u16>,
    pub kind: FlowKind,
    pub req_head: Vec<u8>,
    pub res_head: Option<Vec<u8>>,
}

/// エンドポイント集計用の 1 行（TLS パススルーは含めない）。
#[derive(Debug, Clone)]
pub struct EndpointRow {
    pub id: i64,
    pub source: FlowSource,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    pub status: Option<u16>,
    pub duration_us: i64,
    pub res_body_len: i64,
}

/// UI 用の読み取り専用接続。WAL なので writer と並行して読める。
pub struct Reader {
    decoded: RefCell<DecodedCache>,
    conn: Connection,
    bodies_dir: PathBuf,
}

const SUMMARY_COLS: &str = "id, source, started_at, duration_us, scheme, host, port, method, target,
                            status, req_body_len, res_body_len, error, kind, content_type, edited, note, truncated,
                            (SELECT MAX(severity) FROM findings WHERE flow_id = flows.id), color";

fn summary_from_row(r: &Row<'_>) -> rusqlite::Result<FlowSummary> {
    Ok(FlowSummary {
        id: r.get(0)?,
        source: FlowSource::from_i64(r.get(1)?),
        started_at_us: r.get(2)?,
        duration_us: r.get(3)?,
        scheme: r.get(4)?,
        host: r.get(5)?,
        port: r.get(6)?,
        method: r.get(7)?,
        target: r.get(8)?,
        status: r.get(9)?,
        req_body_len: r.get(10)?,
        res_body_len: r.get(11)?,
        error: r.get(12)?,
        kind: FlowKind::from_i64(r.get(13)?),
        content_type: r.get(14)?,
        edited: r.get(15)?,
        note: r.get(16)?,
        truncated: r.get(17)?,
        max_severity: r.get::<_, Option<i64>>(18)?.map(Severity::from_i64),
        color: r.get::<_, Option<i64>>(19)?.and_then(RowColor::from_i64),
    })
}

impl Reader {
    pub(crate) fn open(db_path: &std::path::Path, bodies_dir: PathBuf) -> Result<Self> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        schema::tune(&conn, false)?;
        conn.create_scalar_function(
            REGEXP_FN,
            2,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| {
                // パターンは同じ文の中では変わらないので、コンパイルしたものを SQLite に持たせて使い回す
                type BoxError = Box<dyn std::error::Error + Send + Sync>;
                let re = ctx.get_or_create_aux(0, |v| -> std::result::Result<regex::Regex, BoxError> {
                    Ok(regex::RegexBuilder::new(v.as_str()?).case_insensitive(true).build()?)
                })?;
                Ok(ctx.get_raw(1).as_str().is_ok_and(|s| re.is_match(s)))
            },
        )?;
        let reader = Self { conn, bodies_dir, decoded: RefCell::default() };
        reader.set_scope(|_, _| true)?;
        Ok(reader)
    }

    pub fn interrupt(&self) -> impl Fn() + Send + Sync + use<> {
        let handle = self.conn.get_interrupt_handle();
        move || handle.interrupt()
    }

    /// 診断対象の判定 (host, target) -> bool を登録する。`Filter::in_scope_only` で使われる。
    /// 判定はアプリ側（ワイルドカード等）にあるので、SQL 関数として差し込む。
    pub fn set_scope(&self, in_scope: impl Fn(&str, &str) -> bool + Send + 'static) -> Result<()> {
        // 古い関数を参照するキャッシュ済みステートメントを捨ててから差し替える
        self.conn.flush_prepared_statement_cache();
        self.conn.create_scalar_function(
            SCOPE_FN,
            2,
            FunctionFlags::SQLITE_UTF8,
            move |ctx| {
                let host: String = ctx.get(0)?;
                let target: String = ctx.get(1)?;
                Ok(in_scope(&host, &target))
            },
        )?;
        Ok(())
    }

    /// 診断対象（`set_scope` で登録した判定）に含まれない通信の ID（昇順）。
    pub fn ids_out_of_scope(&self) -> Result<Vec<i64>> {
        let sql = format!("SELECT id FROM flows WHERE NOT {SCOPE_FN}(host, target) ORDER BY id");
        let ids = self.conn.prepare_cached(&sql)?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(ids)
    }

    /// HAR の元のリクエスト、レスポンスが HTTP/2 だったか。
    pub fn har_http2(&self, id: i64) -> Result<[bool; 2]> {
        let mask: u8 = self.conn.prepare_cached("SELECT har_h2 FROM flows WHERE id = ?1")?
            .query_row([id], |r| r.get(0))?;
        Ok([mask & 1 != 0, mask & 2 != 0])
    }

    pub fn summary(&self, id: i64) -> Result<Option<FlowSummary>> {
        let sql = format!("SELECT {SUMMARY_COLS} FROM flows WHERE id = ?1");
        Ok(self.conn.prepare_cached(&sql)?.query_row([id], summary_from_row).optional()?)
    }

    pub fn detail(&self, id: i64) -> Result<Option<FlowDetail>> {
        self.read_detail(id, true, true, true)
    }

    /// 横断検索・集計用。必要な本文だけを読み、編集前のメッセージは展開しない。
    pub fn analysis_detail(&self, id: i64, request: bool, response: bool) -> Result<Option<FlowDetail>> {
        self.read_detail(id, request, response, false)
    }

    fn read_detail(&self, id: i64, request: bool, response: bool, originals: bool) -> Result<Option<FlowDetail>> {
        let Some(summary) = self.summary(id)? else {
            return Ok(None);
        };
        type Blob = Option<Vec<u8>>;
        type Row = (Vec<u8>, Blob, Blob, Blob, Blob, Blob, Blob, Blob);
        let (row, timing): (Row, Option<Timing>) = self
            .conn
            .prepare_cached(
                "SELECT req_head, req_body, res_head, res_body, orig_req_head, orig_req_body, orig_res_head, orig_res_body,
                        t_blocked, t_dns, t_connect, t_tls, t_send, t_wait, t_receive
                 FROM flows WHERE id = ?1",
            )?
            .query_row([id], |r| {
                let timing = match r.get::<_, Option<i64>>(8)? {
                    Some(blocked_us) => Some(Timing {
                        blocked_us,
                        dns_us: r.get(9)?,
                        connect_us: r.get(10)?,
                        tls_us: r.get(11)?,
                        send_us: r.get::<_, Option<i64>>(12)?.unwrap_or(0),
                        wait_us: r.get::<_, Option<i64>>(13)?.unwrap_or(0),
                        receive_us: r.get::<_, Option<i64>>(14)?.unwrap_or(0),
                    }),
                    None => None,
                };
                Ok(((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?), timing))
            })?;
        let (req_head, req_hash, res_head, res_hash, oq_head, oq_hash, os_head, os_hash) = row;
        let orig = |head: Blob, hash: Blob| -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            match head {
                Some(h) => Ok(Some((h, body_store::get(&self.conn, &self.bodies_dir, hash)?))),
                None => Ok(None),
            }
        };
        Ok(Some(FlowDetail {
            summary,
            req_head,
            req_body: if request { body_store::get(&self.conn, &self.bodies_dir, req_hash)? } else { Vec::new() },
            res_head,
            res_body: if response { body_store::get(&self.conn, &self.bodies_dir, res_hash)? } else { Vec::new() },
            orig_request: if originals { orig(oq_head, oq_hash)? } else { None },
            orig_response: if originals { orig(os_head, os_hash)? } else { None },
            timing,
        }))
    }

    /// 記録からの画面表示用: 接続先と、いずれかのリクエストターゲットが一致する GET のレスポンス（ヘッド, Body）。
    /// 2xx を優先して新しいものを選ぶ。304 と応答の無いものは除く。
    pub fn recorded_response(&self, scheme: &str, host: &str, port: u16, targets: &[&str]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut best: Option<(bool, i64)> = None;
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, status BETWEEN 200 AND 299 FROM flows
             WHERE host = ?1 AND port = ?2 AND scheme = ?3 AND target = ?4 AND method = 'GET'
               AND res_head IS NOT NULL AND status IS NOT NULL AND status <> 304
             ORDER BY status BETWEEN 200 AND 299 DESC, id DESC LIMIT 1",
        )?;
        for target in targets {
            let found = stmt.query_row(rusqlite::params![host, port, scheme, target], |r| Ok((r.get::<_, bool>(1)?, r.get::<_, i64>(0)?))).optional()?;
            best = best.max(found);
        }
        let Some((_, id)) = best else { return Ok(None) };
        Ok(self.read_detail(id, false, true, false)?.and_then(|d| Some((d.res_head?, d.res_body))))
    }

    /// サイトマップ用: `after` より大きい ID のフローの接続先とパス。
    /// TLS パススルーは含めない。`in_scope_only` なら診断対象のものだけ。
    pub fn site_rows_after(&self, after: i64, in_scope_only: bool) -> Result<Vec<SiteRow>> {
        let scope = if in_scope_only { format!(" AND {SCOPE_FN}(host, target)") } else { String::new() };
        let sql = format!(
            "SELECT id, scheme, host, port, target FROM flows WHERE id > ?1 AND source != {}{scope} ORDER BY id",
            FlowSource::Tunnel as u8
        );
        let rows = self
            .conn
            .prepare_cached(&sql)?
            .query_map([after], |r| Ok(SiteRow { id: r.get(0)?, scheme: r.get(1)?, host: r.get(2)?, port: r.get(3)?, target: r.get(4)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// サイトマップの画面ツリー用: `after` より大きい ID の HTML / XHR の通信（古い順）。
    /// ブラウザの操作を表すものだけにするため、プロキシとダミーサーバが応答したもの・HAR から取り込んだものに限る。
    pub fn page_rows_after(&self, after: i64, in_scope_only: bool) -> Result<Vec<PageRow>> {
        let scope = if in_scope_only { format!(" AND {SCOPE_FN}(host, target)") } else { String::new() };
        let sql = format!(
            "SELECT id, scheme, host, port, method, target, status, kind, req_head, res_head FROM flows
             WHERE id > ?1 AND source IN ({}, {}, {}) AND kind IN ({}, {}){scope} ORDER BY id",
            FlowSource::Proxy as u8,
            FlowSource::Mock as u8,
            FlowSource::Import as u8,
            FlowKind::Html as u8,
            FlowKind::Xhr as u8
        );
        let rows = self
            .conn
            .prepare_cached(&sql)?
            .query_map([after], |r| {
                Ok(PageRow {
                    id: r.get(0)?,
                    scheme: r.get(1)?,
                    host: r.get(2)?,
                    port: r.get(3)?,
                    method: r.get(4)?,
                    target: r.get(5)?,
                    status: r.get(6)?,
                    kind: FlowKind::from_i64(r.get(7)?),
                    req_head: r.get(8)?,
                    res_head: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// エンドポイント集計用: `after` より大きい ID の通信（古い順、TLS パススルーを除く）。
    /// `in_scope_only` なら診断対象のものだけ。
    pub fn endpoint_rows_after(&self, after: i64, in_scope_only: bool) -> Result<Vec<EndpointRow>> {
        let scope = if in_scope_only { format!(" AND {SCOPE_FN}(host, target)") } else { String::new() };
        let sql = format!(
            "SELECT id, source, scheme, host, port, method, target, status, duration_us, res_body_len FROM flows
             WHERE id > ?1 AND source != {}{scope} ORDER BY id",
            FlowSource::Tunnel as u8
        );
        let rows = self
            .conn
            .prepare_cached(&sql)?
            .query_map([after], |r| {
                Ok(EndpointRow {
                    id: r.get(0)?,
                    source: FlowSource::from_i64(r.get(1)?),
                    scheme: r.get(2)?,
                    host: r.get(3)?,
                    port: r.get(4)?,
                    method: r.get(5)?,
                    target: r.get(6)?,
                    status: r.get(7)?,
                    duration_us: r.get(8)?,
                    res_body_len: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// フローに記録した WebSocket のメッセージ（`after` より大きい ID、古い順）。
    pub fn ws_messages(&self, flow_id: i64, after: i64) -> Result<Vec<WsMessage>> {
        let rows = self
            .conn
            .prepare_cached(
                "SELECT id, flow_id, at_us, from_client, opcode, len, data FROM ws_messages
                 WHERE flow_id = ?1 AND id > ?2 ORDER BY id",
            )?
            .query_map(params![flow_id, after], |r| {
                Ok(WsMessage {
                    id: r.get(0)?,
                    flow_id: r.get(1)?,
                    at_us: r.get(2)?,
                    from_client: r.get(3)?,
                    opcode: r.get(4)?,
                    len: r.get::<_, i64>(5)? as u64,
                    data: r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn max_id(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT IFNULL(MAX(id), 0) FROM flows", [], |r| r.get(0))?)
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT count(*) FROM flows", [], |r| r.get(0))?)
    }

    /// 一貫したスナップショットを別ファイルに書き出す（エクスポート用）。
    pub(crate) fn vacuum_into(&self, dest: &std::path::Path) -> Result<()> {
        self.conn.execute("VACUUM INTO ?1", [dest.to_string_lossy()])?;
        Ok(())
    }
}
