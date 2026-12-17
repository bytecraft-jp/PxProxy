//! HTTP/1.1 MITM プロキシ。キャプチャしたフローは `px_store::FlowSink` へ送る。

pub mod access_check;
pub mod active_check;
pub mod ca;
mod connection_limiter;
pub mod http1;
pub mod intercept;
pub mod intruder;
pub mod mock;
mod request_edit;
mod request_sender;
pub mod response_analysis;
mod server;
pub mod session;
pub mod settings;
mod tls;
mod websocket;

use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use px_store::{FlowSink, NewFlow};
use settings::CompiledSettings;
use thiserror::Error;

pub use ca::CertAuthority;
pub use intercept::{Decision, Direction, HeldMessage, Interceptor};
pub use mock::{MockRoute, MockServer};
pub use request_sender::{Origin, OutgoingRequest};
pub use settings::{
    ConnectionLimits, DEFAULT_MAX_RECORD_BODY_MB, HostEntry, InterceptRules, ProjectSettings, Scope, ScopeRule,
    UpstreamProxy, parse_host_list, parse_hosts,
};
pub use server::ProxyServer;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("certificate: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid server name: {0}")]
    ServerName(#[from] rustls::pki_types::InvalidDnsNameError),
    #[error("CA: {0}")]
    Ca(String),
    #[error("parse: {0}")]
    Parse(String),
    #[error("upstream: {0}")]
    Upstream(String),
    #[error("{0}")]
    Dropped(&'static str),
}

pub type Result<T> = std::result::Result<T, ProxyError>;

/// 記録するフローを受け取るコールバック（CLI のログ表示用）。
pub type FlowObserver = Arc<dyn Fn(&px_store::NewFlow) + Send + Sync>;

/// プロキシ全体で共有する状態。案件の切り替えは `set_sink` で行う。
pub struct ProxyContext {
    ca: Arc<CertAuthority>,
    client_tls: Arc<rustls::ClientConfig>,
    sink: RwLock<Option<FlowSink>>,
    observer: RwLock<Option<FlowObserver>>,
    interceptor: Interceptor,
    /// 案件の設定（判定用にコンパイル済み）
    settings: RwLock<Arc<CompiledSettings>>,
    /// 再送信・連続送信のセッション維持で引き継ぐ値
    session: session::SessionState,
    limiter: Arc<connection_limiter::ConnectionLimiter>,
    /// 待ち受け中のアドレス（上流が自分自身に向いていないかの判定に使う）
    listeners: RwLock<Vec<SocketAddr>>,
}

impl ProxyContext {
    pub fn new(ca: Arc<CertAuthority>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            ca,
            client_tls: Arc::new(tls::client_config()?),
            sink: RwLock::new(None),
            observer: RwLock::new(None),
            interceptor: Interceptor::default(),
            settings: RwLock::new(Arc::new(CompiledSettings::compile(ProjectSettings::default()).0)),
            session: session::SessionState::default(),
            limiter: Arc::default(),
            listeners: RwLock::new(Vec::new()),
        }))
    }

    /// `addr` へ接続すると、このプロキシ自身の待受に届くか。
    fn is_own_listener(&self, addr: SocketAddr) -> bool {
        self.listeners.read().iter().any(|l| {
            l.port() == addr.port()
                && (l.ip() == addr.ip()
                    || l.ip().is_unspecified()
                    || addr.ip().is_unspecified()
                    || (l.ip().is_loopback() && addr.ip().is_loopback()))
        })
    }

    pub fn ca(&self) -> &CertAuthority {
        &self.ca
    }

    pub fn interceptor(&self) -> &Interceptor {
        &self.interceptor
    }

    /// 案件の設定を反映する。正規表現が不正ならそのエラーを返す（その条件だけ無効）。
    pub fn set_settings(&self, settings: ProjectSettings) -> Option<String> {
        let (compiled, err) = CompiledSettings::compile(settings);
        if compiled.source.session != self.settings().source.session {
            self.session.reset();
        }
        *self.settings.write() = Arc::new(compiled);
        err
    }

    pub fn settings(&self) -> Arc<CompiledSettings> {
        self.settings.read().clone()
    }

    pub fn set_sink(&self, sink: Option<FlowSink>) {
        // 別の案件に Cookie やトークンを持ち越さない
        self.session.reset();
        *self.sink.write() = sink;
    }

    /// 記録の直前に呼ばれるコールバックを設定する。
    pub fn set_observer(&self, observer: Option<FlowObserver>) {
        *self.observer.write() = observer;
    }

    /// 記録する。記録した ID を返す（案件を開いていなければ None）。
    fn submit(&self, mut flow: NewFlow) -> Option<i64> {
        self.prepare_record(&mut flow);
        self.sink.read().as_ref().map(|s| s.submit(flow))
    }

    /// 記録して、続けて同じ案件へ書き込むための sink と記録した ID を返す（WebSocket のメッセージ用）。
    /// 案件を切り替えても、接続が続く間は元の案件に書く。
    fn submit_with_sink(&self, mut flow: NewFlow) -> Option<(FlowSink, i64)> {
        self.prepare_record(&mut flow);
        let sink = self.sink.read().clone()?;
        let id = sink.submit(flow);
        Some((sink, id))
    }

    /// 記録の直前の処理（所要時間の仕上げとコールバック）。
    fn prepare_record(&self, flow: &mut NewFlow) {
        set_receive_time(flow);
        if let Some(observer) = self.observer.read().as_ref() {
            observer(flow);
        }
    }
}

/// 所要時間の内訳の「受信」を、全体から他の段階を引いた残りにする。
fn set_receive_time(flow: &mut NewFlow) {
    if let Some(t) = &mut flow.timing {
        t.receive_us = (flow.duration_us - t.before_send_us() - t.send_us - t.wait_us).max(0);
    }
}
