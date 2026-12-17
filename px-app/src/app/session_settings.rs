//! 「診断対象 / ルール」タブのセッション維持の設定と、ログの通信をログイン・トークン取得に使う操作。

use egui::RichText;
use px_proxy::Origin;
use px_proxy::session::{HeaderRule, MAX_LOGIN_FAILURES, SessionRequest, SessionSettings, TokenRule};

use super::PxApp;
use super::style::RED;

/// ログの通信の使い道。
#[derive(Clone, Copy)]
pub(super) enum SessionUse {
    Login,
    TokenPage,
}

impl PxApp {
    /// ログの通信のリクエストを、ログインまたはトークンを取るリクエストとして登録する。
    pub(super) fn use_for_session(&mut self, id: i64, purpose: SessionUse) {
        let Some(reader) = &self.reader else { return };
        let d = match reader.detail(id) {
            Ok(Some(d)) if d.summary.source != px_store::FlowSource::Tunnel => d,
            Ok(_) => {
                self.status_message = "この通信にはリクエストの記録がありません".into();
                return;
            }
            Err(e) => {
                self.status_message = format!("読み込みに失敗: {e}");
                return;
            }
        };
        let host = d.summary.host.clone();
        let origin = Origin { https: d.summary.scheme == "https", host: d.summary.host, port: d.summary.port };
        let (text, binary) = super::editor_text::to_editor_text(&d.req_head, d.req_body);
        if binary.is_some() {
            self.status_message = "Body がバイナリのリクエストは使えません".into();
            return;
        }
        let request = SessionRequest { origin: origin.to_string(), text };
        let mut s = self.settings.clone();
        if s.session.hosts.trim().is_empty() {
            s.session.hosts = host;
        }
        let what = match purpose {
            SessionUse::Login => {
                s.session.login.push(request);
                "ログインのリクエスト"
            }
            SessionUse::TokenPage => {
                s.session.token_page = request;
                "トークンを取るリクエスト"
            }
        };
        self.apply_settings(s);
        self.status_message = format!("#{id} を{what}に登録しました（「診断対象 / ルール」タブのセッション維持）");
    }
}

/// 再ログインを許し直すボタンが押されたら true。
pub(super) fn session_section(ui: &mut egui::Ui, s: &mut SessionSettings, relogin_stopped: bool) -> bool {
    let mut allow = false;
    ui.heading("セッション維持（再送信・連続送信）");
    ui.label(
        RichText::new(
            "再送信・連続送信で送るリクエストの認証情報を、有効なものに保ちます。応答からログアウトを検知するとログインし直して 1 回だけ送り直し、CSRF トークンなどは取り直した値に差し替えます。プロキシを通るブラウザの通信は変えません。",
        )
        .weak(),
    );
    ui.checkbox(&mut s.enabled, "セッション維持を使う");
    if relogin_stopped {
        ui.horizontal(|ui| {
            ui.colored_label(RED, format!("ログインし直しても戻らないことが {MAX_LOGIN_FAILURES} 回続いたため、再ログインを止めています"));
            allow = ui.button("もう一度許す").clicked();
        });
    }
    for e in s.errors() {
        ui.colored_label(RED, e);
    }
    ui.add_enabled_ui(s.enabled, |ui| {
        ui.horizontal(|ui| {
            ui.label("使う画面");
            ui.checkbox(&mut s.intruder, "連続送信");
            ui.checkbox(&mut s.repeater, "再送信");
        });
        ui.label("対象のホスト（空白・改行区切り、* と ? のワイルドカード）");
        ui.add(
            egui::TextEdit::multiline(&mut s.hosts)
                .hint_text("app.example.com")
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace),
        );

        ui.add_space(8.0);
        ui.strong("ログアウトの検知と再ログイン");
        ui.horizontal(|ui| {
            ui.label("ログアウト時の応答（正規表現）");
            ui.add(
                egui::TextEdit::singleline(&mut s.logged_out)
                    .hint_text("(?i)location: .*/login|ログインしてください")
                    .desired_width(420.0)
                    .font(egui::TextStyle::Monospace),
            );
        });
        ui.label(
            RichText::new("ヘッダと Body を調べます。一致したら、次のリクエストを上から順に送り、Set-Cookie の値を以降のリクエストに使います。ログの右クリック →「セッション維持に使う」でも登録できます。").weak(),
        );
        let mut remove = None;
        for (n, r) in s.login.iter_mut().enumerate() {
            ui.push_id(("login", n), |ui| {
                if request_editor(ui, &format!("ログイン {}", n + 1), r) {
                    remove = Some(n);
                }
            });
        }
        if let Some(n) = remove {
            s.login.remove(n);
        }
        if ui.button("＋ ログインのリクエストを追加").clicked() {
            s.login.push(SessionRequest { origin: "https://example.com".into(), text: String::new() });
        }

        ui.add_space(8.0);
        ui.strong("トークンの差し替え");
        ui.label(
            RichText::new("直前の応答から値を取り、同じ名前の Query・form・JSON・multipart・Cookie・ヘッダの値を差し替えます。正規表現が空なら、その名前の <input> か <meta> の値を使います。")
                .weak(),
        );
        let mut remove = None;
        egui::Grid::new("session_tokens").num_columns(4).spacing([8.0, 4.0]).show(ui, |ui| {
            let h = ui.spacing().interact_size.y;
            for (n, t) in s.tokens.iter_mut().enumerate() {
                ui.checkbox(&mut t.enabled, "").on_hover_text("有効 / 無効");
                ui.add_sized([200.0, h], egui::TextEdit::singleline(&mut t.name).hint_text("csrf_token"));
                ui.add_sized([380.0, h], egui::TextEdit::singleline(&mut t.extract).hint_text("\"token\":\"([^\"]+)\"（空なら自動）"));
                if ui.small_button("削除").clicked() {
                    remove = Some(n);
                }
                ui.end_row();
            }
        });
        if let Some(n) = remove {
            s.tokens.remove(n);
        }
        if ui.button("＋ トークンを追加").clicked() {
            s.tokens.push(TokenRule::default());
        }
        if s.token_page.is_empty() {
            if ui.button("送信のたびにトークンを取り直す…").on_hover_text("1 回しか使えないトークン向け。並列数にかかわらず 1 件ずつ送ります").clicked() {
                s.token_page = SessionRequest { origin: "https://example.com".into(), text: "GET / HTTP/1.1\nHost: example.com\n\n".into() };
            }
        } else if request_editor(ui, "送信のたびに先に送り、トークンを取るリクエスト（1 件ずつ送ります）", &mut s.token_page) {
            s.token_page = SessionRequest::default();
        }

        ui.add_space(8.0);
        ui.strong("ヘッダの差し替え（無ければ足す）");
        let mut remove = None;
        egui::Grid::new("session_headers").num_columns(4).spacing([8.0, 4.0]).show(ui, |ui| {
            let h = ui.spacing().interact_size.y;
            for (n, r) in s.headers.iter_mut().enumerate() {
                ui.checkbox(&mut r.enabled, "").on_hover_text("有効 / 無効");
                ui.add_sized([200.0, h], egui::TextEdit::singleline(&mut r.name).hint_text("Authorization"));
                ui.add_sized([380.0, h], egui::TextEdit::singleline(&mut r.value).hint_text("Bearer …"));
                if ui.small_button("削除").clicked() {
                    remove = Some(n);
                }
                ui.end_row();
            }
        });
        if let Some(n) = remove {
            s.headers.remove(n);
        }
        if ui.button("＋ ヘッダを追加").clicked() {
            s.headers.push(HeaderRule::default());
        }
    });
    ui.label(
        RichText::new("連続送信のペイロードは、トークンや Cookie の位置にあっても差し替えません。ここに書いた認証情報は settings.toml に平文で保存され、zip エクスポートにも含まれます。")
            .small()
            .weak(),
    );
    allow
}

/// 削除が押されたら true。
fn request_editor(ui: &mut egui::Ui, title: &str, r: &mut SessionRequest) -> bool {
    let mut remove = false;
    ui.horizontal(|ui| {
        ui.label(title);
        ui.add(egui::TextEdit::singleline(&mut r.origin).desired_width(260.0).hint_text("https://example.com"));
        remove = ui.small_button("削除").clicked();
    });
    ui.add(
        egui::TextEdit::multiline(&mut r.text)
            .hint_text("POST /login HTTP/1.1\nHost: example.com\nContent-Type: application/x-www-form-urlencoded\n\nuser=…&password=…")
            .desired_rows(5)
            .desired_width(f32::INFINITY)
            .font(egui::TextStyle::Monospace),
    );
    remove
}
