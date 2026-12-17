//! 単一の writer スレッド。プロキシ側は `FlowSink::submit` でキューに積むだけで
//! DB を待たない。writer はまとめてトランザクションでコミットする。
//!
//! パッシブチェックはワーカーで並列化し、結果だけをこのスレッドで書き込む。新しいフローは記録と同じトランザクションで調べ、
//! 調べ残し（v4 より前に記録したもの・再スキャン）は空いた時間に少しずつ調べる。
//! どこまで調べたかは meta.passive_upto に残すので、途中で閉じても次に開いたとき続きから進む。

mod flows;
mod passive_scan;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use parking_lot::Mutex;
use rusqlite::{Connection, params};

use flows::{delete_flow, insert_flow, remove_orphans};
use passive_scan::{insert_findings, scan_batch};
use crate::{RowColor, NewFlow, Result, WsMessage, schema};

const BATCH_MAX: usize = 1024;
const BATCH_WINDOW: Duration = Duration::from_millis(30);
/// どこまでパッシブチェックを済ませたか（この ID 以下は済み）
const PASSIVE_UPTO: &str = "passive_upto";

#[derive(Default, Clone, Copy)]
pub struct Changes(u8);

impl Changes {
    const FLOWS: u8 = 1;
    const WEBSOCKET: u8 = 2;
    const ANNOTATIONS: u8 = 4;
    const RESET: u8 = 8;
    const FINDINGS: u8 = 16;

    pub fn flows(self) -> bool {
        self.0 & Self::FLOWS != 0
    }
    pub fn websocket(self) -> bool {
        self.0 & Self::WEBSOCKET != 0
    }
    pub fn annotations(self) -> bool {
        self.0 & Self::ANNOTATIONS != 0
    }
    pub fn reset(self) -> bool {
        self.0 & Self::RESET != 0
    }
    pub fn findings(self) -> bool {
        self.0 & Self::FINDINGS != 0
    }
}

pub type CommitHook = Arc<dyn Fn() + Send + Sync>;

/// writer スレッドへの書き込み要求。
enum WriteOp {
    Insert(i64, Box<NewFlow>, u8),
    Ws(Box<WsMessage>),
    /// メモの更新（None で削除）
    SetNote { id: i64, note: Option<String> },
    /// 色の更新（None で外す）
    SetColor { ids: Vec<i64>, color: Option<RowColor> },
    /// フローを消す（WebSocket のメッセージ・検出・参照されなくなった Body も）
    Delete(Vec<i64>),
    /// パッシブチェックの結果を消して最初から調べ直す
    Rescan,
}

impl WriteOp {
    /// コミットしたときに通知する変更の種類（`Changes` のビット和）。
    fn changes(&self) -> u8 {
        match self {
            Self::Insert(..) => Changes::FLOWS | Changes::FINDINGS,
            Self::Ws(_) => Changes::WEBSOCKET,
            Self::SetNote { .. } | Self::SetColor { .. } => Changes::ANNOTATIONS,
            Self::Delete(_) => Changes::FLOWS | Changes::RESET | Changes::FINDINGS,
            Self::Rescan => Changes::RESET | Changes::FINDINGS,
        }
    }
}

/// プロキシ等からフローを投入するためのハンドル。clone して使う。
#[derive(Clone)]
pub struct FlowSink {
    tx: Sender<WriteOp>,
    /// 次に振るフロー ID。採番と送信を同じロックの中で行い、キューの順と ID の順を揃える。
    next_id: Arc<Mutex<i64>>,
}

impl FlowSink {
    /// ノンブロッキング。記録される ID を返す（writer が終了済みなら破棄する）。
    pub fn submit(&self, flow: NewFlow) -> i64 {
        self.submit_with_protocol(flow, 0)
    }

    pub(crate) fn submit_with_protocol(&self, flow: NewFlow, h2: u8) -> i64 {
        let mut next = self.next_id.lock();
        let id = *next;
        *next += 1;
        if self.tx.send(WriteOp::Insert(id, Box::new(flow), h2)).is_err() {
            tracing::warn!("flow dropped: writer closed");
        }
        id
    }

    /// WebSocket のメッセージを記録する。`msg.flow_id` は `submit` が返した ID。
    pub fn submit_ws(&self, msg: WsMessage) {
        if self.tx.send(WriteOp::Ws(Box::new(msg))).is_err() {
            tracing::warn!("websocket message dropped: writer closed");
        }
    }

    /// フローのメモを設定する（空白だけなら削除）。ノンブロッキングで、記録と同じ順に書き込む。
    pub fn set_note(&self, id: i64, note: &str) {
        let note = (!note.trim().is_empty()).then(|| note.to_owned());
        if self.tx.send(WriteOp::SetNote { id, note }).is_err() {
            tracing::warn!("note dropped: writer closed");
        }
    }

    /// フローに色を付ける（None で外す）。ノンブロッキング。
    pub fn set_color(&self, ids: Vec<i64>, color: Option<RowColor>) {
        if self.tx.send(WriteOp::SetColor { ids, color }).is_err() {
            tracing::warn!("color dropped: writer closed");
        }
    }

    /// フローを消す。元に戻せない。ノンブロッキングで、記録と同じ順に書き込む。
    pub fn delete(&self, ids: Vec<i64>) {
        if self.tx.send(WriteOp::Delete(ids)).is_err() {
            tracing::warn!("delete dropped: writer closed");
        }
    }

    /// パッシブチェックを全フローについてやり直す（バックグラウンドで進む）。
    pub fn rescan_passive(&self) {
        let _ = self.tx.send(WriteOp::Rescan);
    }
}

pub(crate) struct Writer {
    tx: Option<Sender<WriteOp>>,
    next_id: Arc<Mutex<i64>>,
    changes: Arc<AtomicU8>,
    join: Option<JoinHandle<()>>,
}

impl Writer {
    pub fn spawn(conn: Connection, bodies_dir: PathBuf, on_commit: Option<CommitHook>) -> Result<Self> {
        let max: i64 = conn.query_row("SELECT IFNULL(MAX(id), 0) FROM flows", [], |r| r.get(0))?;
        let scanned_upto = schema::meta_get(&conn, PASSIVE_UPTO)?.min(max);
        let (tx, rx) = crossbeam_channel::unbounded();
        let changes = Arc::new(AtomicU8::default());
        let pending = changes.clone();
        let join = std::thread::Builder::new()
            .name("px-store-writer".into())
            .spawn(move || WriterWorker { conn, bodies_dir, scanned_upto, max_id: max }.run(rx, on_commit, pending))
            .expect("spawn writer thread");
        Ok(Self { changes, tx: Some(tx), next_id: Arc::new(Mutex::new(max + 1)), join: Some(join) })
    }

    pub fn take_changes(&self) -> Changes {
        Changes(self.changes.swap(0, Ordering::AcqRel))
    }

    pub fn sink(&self) -> FlowSink {
        FlowSink { tx: self.tx.clone().expect("writer open"), next_id: self.next_id.clone() }
    }

    /// 自身の送信側を閉じ、残りを書き終えるまで待つ。
    /// 他に FlowSink が生きている間は戻らないので、先にそれらを捨てること。
    pub fn close(&mut self) {
        self.tx.take();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.close();
    }
}

/// writer スレッドの本体。
struct WriterWorker {
    conn: Connection,
    bodies_dir: PathBuf,
    /// この ID 以下はパッシブチェック済み
    scanned_upto: i64,
    /// 記録済みの最大の ID
    max_id: i64,
}

impl WriterWorker {
    fn has_backlog(&self) -> bool {
        self.scanned_upto < self.max_id
    }

    fn run(mut self, rx: Receiver<WriteOp>, on_commit: Option<CommitHook>, changes: Arc<AtomicU8>) {
        let mut batch = Vec::with_capacity(BATCH_MAX);
        loop {
            // 調べ残しがあれば待たずに進める
            let first = if self.has_backlog() {
                match rx.try_recv() {
                    Ok(op) => Some(op),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Disconnected) => break,
                }
            } else {
                match rx.recv() {
                    Ok(op) => Some(op),
                    Err(_) => break,
                }
            };
            let mut closed = false;
            if let Some(op) = first {
                batch.push(op);
                let deadline = Instant::now() + BATCH_WINDOW;
                while batch.len() < BATCH_MAX {
                    match rx.recv_deadline(deadline) {
                        Ok(op) => batch.push(op),
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => {
                            closed = true;
                            break;
                        }
                    }
                }
                let (upto, max_id) = (self.scanned_upto, self.max_id);
                match self.write_batch(&batch) {
                    Ok(()) => {
                        let flags = batch.iter().fold(0, |bits, op| bits | op.changes());
                        changes.fetch_or(flags, Ordering::Release);
                        if let Some(hook) = &on_commit {
                            hook();
                        }
                    }
                    Err(e) => {
                        tracing::error!("failed to write {} operations: {e}", batch.len());
                        (self.scanned_upto, self.max_id) = (upto, max_id);
                    }
                }
                batch.clear();
            }
            if closed {
                break;
            }
            if self.has_backlog() {
                let upto = self.scanned_upto;
                match self.scan_backlog_batch() {
                    Ok(()) => {
                        changes.fetch_or(Changes::FINDINGS, Ordering::Release);
                        if let Some(hook) = &on_commit {
                            hook();
                        }
                    }
                    Err(e) => {
                        // 同じところで失敗し続けないよう、調べ残しは諦める（再スキャンでやり直せる）
                        tracing::error!("passive scan failed: {e}");
                        self.scanned_upto = upto.max(self.max_id);
                    }
                }
            }
        }
        // 閉じる前に WAL を本体へ反映しておく（コピー時に -wal を持ち回らなくて済む）。
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    fn write_batch(&mut self, batch: &[WriteOp]) -> Result<()> {
        let flows: Vec<_> = batch
            .iter()
            .filter_map(|op| match op {
                WriteOp::Insert(_, f, _) if !self.has_backlog() => Some(f.as_ref()),
                _ => None,
            })
            .collect();
        let mut results = scan_batch(&flows).into_iter();
        let tx = self.conn.transaction()?;
        // 消したフローが参照していた Body（他から参照されていなければ最後に消す）
        let mut orphans: HashSet<Vec<u8>> = HashSet::new();
        for op in batch {
            match op {
                WriteOp::Insert(id, f, h2) => {
                    insert_flow(&tx, &self.bodies_dir, *id, f)?;
                    if *h2 != 0 {
                        tx.prepare_cached("UPDATE flows SET har_h2 = ?1 WHERE id = ?2")?.execute(params![h2,id])?;
                    }
                    // 調べ残しが無ければ、手元のデータでそのまま調べる
                    if self.scanned_upto == self.max_id && self.scanned_upto == id - 1 {
                        insert_findings(&tx, *id, results.next().expect("scanned flow"))?;
                        self.scanned_upto = *id;
                    }
                    self.max_id = self.max_id.max(*id);
                }
                WriteOp::Ws(m) => {
                    tx.prepare_cached(
                        "INSERT INTO ws_messages(flow_id, at_us, from_client, opcode, len, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?
                    .execute(params![m.flow_id, m.at_us, m.from_client, m.opcode, m.len as i64, m.data])?;
                }
                WriteOp::SetNote { id, note } => {
                    tx.prepare_cached("UPDATE flows SET note = ?2 WHERE id = ?1")?.execute(params![id, note])?;
                }
                WriteOp::SetColor { ids, color } => {
                    let mut st = tx.prepare_cached("UPDATE flows SET color = ?2 WHERE id = ?1")?;
                    for id in ids {
                        st.execute(params![id, color.map(|c| c as u8)])?;
                    }
                }
                WriteOp::Delete(ids) => {
                    for id in ids {
                        orphans.extend(delete_flow(&tx, *id)?);
                    }
                }
                WriteOp::Rescan => {
                    tx.execute("DELETE FROM findings", [])?;
                    self.scanned_upto = 0;
                }
            }
        }
        let files = if orphans.is_empty() { Vec::new() } else { remove_orphans(&tx, &self.bodies_dir, orphans)? };
        schema::meta_set(&tx, PASSIVE_UPTO, self.scanned_upto)?;
        tx.commit()?;
        for f in files {
            if let Err(e) = std::fs::remove_file(&f) {
                tracing::warn!("failed to remove {}: {e}", f.display());
            }
        }
        Ok(())
    }
}

pub(crate) fn open_conn(path: &std::path::Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    schema::tune(&conn, true)?;
    Ok(conn)
}
