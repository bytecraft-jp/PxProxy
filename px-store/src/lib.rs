//! 案件（プロジェクト）単位の永続化層。
//!
//! 1 案件 = 1 ディレクトリ:
//! ```text
//! <name>.pxproj/
//! ├─ project.toml      フォーマットバージョン等
//! ├─ settings.toml     診断対象・ルールなど（中身は利用側が決める）
//! ├─ repeater.json     Repeater のタブ（同上）
//! ├─ intruder.json     Intruder の設定と結果（同上）
//! ├─ project.sqlite    メタデータ (WAL)
//! └─ bodies/ab/cd/<blake3>.zst   大きい Body (zstd 圧縮, コンテンツアドレス)
//! ```
//! パスはすべて相対で扱うので、ディレクトリごとコピー/zip すれば移動できる。

mod body_store;
mod classify;
pub mod codec;
mod content_encoding;
mod error;
mod har;
mod headers;
mod model;
pub mod passive;
mod project;
mod reader;
mod schema;
mod text;
pub mod url;
pub mod versions;
mod writer;

pub use body_store::INLINE_THRESHOLD;
pub use error::{Result, StoreError};
pub use classify::{FlowKind, classify};
pub use content_encoding::decode_content;
pub use headers::{content_type, header_value};
pub use model::{
    EDITED_REQUEST, EDITED_RESPONSE, Finding, FindingGroup, FlowDetail, FlowSource, FlowSummary, RowColor, NewFlow,
    TRUNCATED_REQUEST, TRUNCATED_RESPONSE, Timing, WsMessage,
};
pub use passive::Severity;
pub use project::{Manifest, Progress, Project};
pub use reader::{
    ALL_COLORS, ALL_KINDS, ALL_METHODS, ALL_STATUS, ContentQuery, EndpointRow, Filter, MethodClass, NO_COLOR, PageRow, Reader,
    Scan, SearchIn, SiteFilter, SiteRow, StatusClass,
};
pub use text::truncate_str;
pub use writer::{Changes, CommitHook, FlowSink};
