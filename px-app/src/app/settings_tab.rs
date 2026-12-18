//! 設定タブ（診断対象 / Intercept ルール / hosts / 接続の制限 / 上流プロキシ / TLS パススルー / 記録）と
//! settings.toml の読み書き。

use egui::RichText;
use px_proxy::{ProjectSettings, ScopeRule};
use px_store::FlowKind;

use super::session_settings::session_section;
use super::style::{RED, chip};
use super::PxApp;

impl PxApp {
    /// 案件の settings.toml を読み込んで反映する（無ければ既定値）。
    pub(super) fn load_settings(&mut self) {
        let settings = match &self.project {
            Some(p) => match std::fs::read_to_string(p.settings_path()) {
                Ok(text) => toml::from_str(&text).unwrap_or_else(|e| {
                    self.status_message = format!("settings.toml を読めませんでした（既定値を使用）: {e}");
                    ProjectSettings::default()
                }),
                Err(_) => ProjectSettings::default(),
            },
            None => ProjectSettings::default(),
        };
        self.settings = settings.clone();
        self.settings_error = self.proxy_ctx.set_settings(settings);
    }

    /// History の「診断対象のみ」で使う判定を、現在の設定で読み取り接続に登録する。
    pub(super) fn sync_scope_filter(&mut self) {
        let Some(reader) = &self.reader else { return };
        let scope = self.settings.scope.clone();
        if let Err(e) = reader.set_scope(move |host, target| scope.contains(host, target)) {
            self.status_message = format!("診断対象フィルタの設定に失敗: {e}");
        }
        if self.history.filter.in_scope_only {
            self.reset_history_search();
        }
        self.findings.reload();
        if self.endpoints.in_scope_only {
            self.endpoints.reset();
        }
    }

    pub(super) fn apply_settings(&mut self, settings: ProjectSettings) {
        let scope_changed = settings.scope != self.settings.scope;
        self.settings = settings.clone();
        self.settings_error = self.proxy_ctx.set_settings(settings);
        if scope_changed {
            self.sync_scope_filter();
        }
        let Some(p) = &self.project else { return };
        let result = toml::to_string_pretty(&self.settings)
            .map_err(|e| e.to_string())
            .and_then(|text| std::fs::write(p.settings_path(), text).map_err(|e| e.to_string()));
        if let Err(e) = result {
            self.status_message = format!("設定の保存に失敗: {e}");
        }
    }

    /// History の右クリックから診断対象にホストを追加する。
    pub(super) fn add_scope_host(&mut self, host: &str, exclude: bool) {
        let mut s = self.settings.clone();
        let list = if exclude { &mut s.scope.exclude } else { &mut s.scope.include };
        if !list.iter().any(|r| r.host.eq_ignore_ascii_case(host) && r.path.is_empty()) {
            list.push(ScopeRule { enabled: true, host: host.to_string(), path: String::new() });
        }
        self.apply_settings(s);
        self.status_message = format!("{host} を診断対象{}", if exclude { "から除外しました" } else { "に追加しました" });
    }

    /// History の右クリックから TLS パススルーにホストを追加する。
    pub(super) fn add_passthrough_host(&mut self, host: &str) {
        let mut s = self.settings.clone();
        if !px_proxy::parse_host_list(&s.tls_passthrough).iter().any(|h| h.eq_ignore_ascii_case(host)) {
            if !s.tls_passthrough.is_empty() && !s.tls_passthrough.ends_with('\n') {
                s.tls_passthrough.push('\n');
            }
            s.tls_passthrough.push_str(host);
            s.tls_passthrough.push('\n');
        }
        self.apply_settings(s);
        self.status_message = format!("{host} を TLS パススルーに追加しました（新しい接続から復号せずに中継します）");
    }

    pub(super) fn settings_tab(&mut self, ui: &mut egui::Ui) {
        let mut s = self.settings.clone();
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong("設定へ移動");
            for name in ["診断範囲", "保留ルール", "名前解決", "接続制限", "上流", "TLS", "セッション", "記録容量"] {
                if ui.button(name).clicked() { jump = Some(name); }
            }
        });
        ui.small("この案件の設定は変更時に自動保存されます。");
        ui.separator();
        let anchor = |ui: &egui::Ui, name: &str| {
            if jump == Some(name) { ui.scroll_to_cursor(Some(egui::Align::TOP)); }
        };
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.set_max_width(900.0);
            anchor(ui, "診断範囲");
            ui.heading("診断対象（ホスト・パス）");
            ui.label(
                RichText::new(
                    "この案件で診断するホスト・パスの範囲です。「含める」が空の場合、ログの絞り込みでは全ホストを含みます。権限チェック・能動チェックの送信は無効です。ホストは * と ? のワイルドカード（例: *.example.com）、パスは前方一致で、「除外」が優先されます。",
                )
                .weak(),
            );
            ui.add_space(6.0);
            ui.strong("診断対象に含める");
            rule_list(ui, "scope_include", &mut s.scope.include);
            ui.add_space(8.0);
            ui.strong("診断対象から除外");
            rule_list(ui, "scope_exclude", &mut s.scope.exclude);

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "保留ルール");
            ui.heading("インターセプトルール");
            let r = &mut s.intercept;
            ui.checkbox(&mut r.only_in_scope, "診断対象の通信だけ止める");
            ui.horizontal_wrapped(|ui| {
                ui.label("止めない種類");
                for k in FlowKind::ALL {
                    chip(ui, &mut r.skip_kinds, k.bit(), k.label());
                }
            });
            ui.horizontal(|ui| {
                ui.label("URL 正規表現");
                ui.add(
                    egui::TextEdit::singleline(&mut r.url_regex)
                        .hint_text("空なら全て（例: /api/|\\.php）")
                        .desired_width(420.0)
                        .font(egui::TextStyle::Monospace),
                );
            });
            if let Some(e) = &self.settings_error {
                ui.colored_label(RED, e);
            }
            ui.add_space(6.0);
            ui.checkbox(&mut r.responses, "レスポンスもルールで止める（個別指定はインターセプト画面の「このレスポンスも止める」）");
            ui.add_enabled_ui(r.responses, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Content-Type に含む");
                    ui.add(
                        egui::TextEdit::singleline(&mut r.response_content_types)
                            .hint_text("カンマ区切り、空なら全て（例: html, json）")
                            .desired_width(320.0),
                    );
                });
            });
            ui.add_space(6.0);
            ui.checkbox(&mut r.fix_content_length, "Body を編集したら Content-Length / chunked を自動で付け直す");
            ui.checkbox(&mut r.switch_to_tab, "通信を止めたらインターセプトタブへ切り替える");

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "名前解決");
            ui.heading("hosts（名前解決の上書き）");
            ui.label(
                RichText::new(
                    "OS の hosts ファイルと同じ書式で、接続先の IP アドレスを指定します（1 行に「IP ホスト名…」、# 以降はコメント）。ホスト名には * と ? のワイルドカードが使え、上の行が優先されます。Host ヘッダや TLS の SNI・証明書の検証は元のホスト名のままです。再送信にも適用されます。",
                )
                .weak(),
            );
            ui.add(
                egui::TextEdit::multiline(&mut s.hosts)
                    .hint_text("192.0.2.10   www.example.com api.example.com\n127.0.0.1    *.staging.example.com")
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            for e in px_proxy::parse_hosts(&s.hosts).1 {
                ui.colored_label(RED, e);
            }

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "接続制限");
            ui.heading("接続の制限");
            ui.label(
                RichText::new(
                    "ルータの IP フラッド検出などに引っ掛かる場合に、接続先への接続を抑えます（0 は無制限）。上限に達した通信は空きが出るまで待ち、待っている通信があれば keep-alive で使っていない接続から閉じます。再送信にも適用されます。",
                )
                .weak(),
            );
            let l = &mut s.limits;
            egui::Grid::new("limits").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                ui.label("同時接続数の上限");
                ui.add(egui::DragValue::new(&mut l.max_connections).range(0..=1000).suffix(" 本"));
                ui.end_row();
                ui.label("新規接続の上限");
                ui.add(egui::DragValue::new(&mut l.max_new_per_sec).range(0..=1000).prefix("1 秒あたり ").suffix(" 本"));
                ui.end_row();
            });

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "上流");
            ui.heading("上流プロキシ");
            ui.label(
                RichText::new(
                    "社内プロキシなどを経由して接続先へつなぎます。HTTPS は CONNECT、平文 HTTP は absolute-form で送ります。再送信と TLS パススルーにも適用されます。",
                )
                .weak(),
            );
            let u = &mut s.upstream;
            ui.checkbox(&mut u.enabled, "上流プロキシを使う");
            ui.add_enabled_ui(u.enabled, |ui| {
                egui::Grid::new("upstream").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    let h = ui.spacing().interact_size.y;
                    ui.label("アドレス");
                    ui.add_sized([280.0, h], egui::TextEdit::singleline(&mut u.address).hint_text("proxy.example.com:8080"));
                    ui.end_row();
                    ui.label("ユーザー名");
                    ui.add_sized([280.0, h], egui::TextEdit::singleline(&mut u.username).hint_text("空なら認証しない"));
                    ui.end_row();
                    ui.label("パスワード");
                    ui.add_sized([280.0, h], egui::TextEdit::singleline(&mut u.password).password(true));
                    ui.end_row();
                });
                ui.label("上流プロキシを通さずに直接つなぐホスト（空白・改行区切り、* と ? のワイルドカード、# 以降はコメント）");
                ui.add(
                    egui::TextEdit::multiline(&mut u.bypass)
                        .hint_text("localhost 127.0.0.1\n*.internal.example.com")
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
            if let Err(e) = u.parse() {
                ui.colored_label(RED, format!("{e}（直接つなぎます）"));
            }
            ui.label(
                RichText::new("認証情報は settings.toml に平文で保存され、zip エクスポートにも含まれます。").small().weak(),
            );

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "TLS");
            ui.heading("TLS パススルー（復号しないホスト）");
            ui.label(
                RichText::new(
                    "ここに書いたホストの HTTPS は復号せず、そのまま中継します。証明書ピンニングで失敗するアプリや、OS の更新など診断対象外の通信に使います。CONNECT のホスト名か SNI が一致すれば対象です（空白・改行区切り、* と ? のワイルドカード、# 以降はコメント）。ログには接続の記録だけが残ります。",
                )
                .weak(),
            );
            ui.add(
                egui::TextEdit::multiline(&mut s.tls_passthrough)
                    .hint_text("*.apple.com\nupdate.example.com")
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "セッション");
            if session_section(ui, &mut s.session, self.proxy_ctx.relogin_stopped()) {
                self.proxy_ctx.allow_relogin();
            }

            ui.add_space(16.0);
            ui.separator();
            anchor(ui, "記録容量");
            ui.heading("記録");
            ui.label(
                RichText::new(
                    "Body がこの大きさを超えた通信は、転送はそのまま行い、記録は先頭だけにします（メモリと案件フォルダの容量を抑えます）。WebSocket のメッセージにも 1 件ごとに適用されます。インターセプトで止めた通信は全体を記録します。",
                )
                .weak(),
            );
            ui.horizontal(|ui| {
                ui.label("記録する Body の上限");
                ui.add(egui::DragValue::new(&mut s.max_record_body_mb).range(1..=1024).suffix(" MB"));
            });

            ui.add_space(12.0);
            ui.menu_button("このタブの設定を初期化…", |ui| {
                ui.label("このタブの全項目が既定値に戻ります。元に戻せません。");
                ui.label("ダミーサーバと権限チェックの設定は残ります。");
                ui.horizontal(|ui| {
                    if ui.button("キャンセル").clicked() { ui.close(); }
                    if ui.button("初期化する").clicked() {
                        s = ProjectSettings { mock_servers: s.mock_servers.clone(), access_check: s.access_check.clone(), ..Default::default() };
                        ui.close();
                    }
                });
            });
            ui.label(RichText::new("設定は案件フォルダの settings.toml に保存され、zip エクスポートにも含まれます。").small().weak());
        });
        if s != self.settings {
            self.apply_settings(s);
        }
    }
}

fn rule_list(ui: &mut egui::Ui, id: &str, rules: &mut Vec<ScopeRule>) {
    let mut remove = None;
    if !rules.is_empty() {
        egui::Grid::new(id).num_columns(4).spacing([8.0, 4.0]).show(ui, |ui| {
            ui.label("");
            ui.label(RichText::new("ホスト").weak());
            ui.label(RichText::new("パス（前方一致）").weak());
            ui.label("");
            ui.end_row();
            for (i, r) in rules.iter_mut().enumerate() {
                ui.checkbox(&mut r.enabled, "").on_hover_text("有効 / 無効");
                // Grid のセル内では desired_width が効かないのでサイズを固定する
                let h = ui.spacing().interact_size.y;
                ui.add_sized([280.0, h], egui::TextEdit::singleline(&mut r.host).hint_text("*.example.com"));
                ui.add_sized([220.0, h], egui::TextEdit::singleline(&mut r.path).hint_text("/api（空なら全て）"));
                if ui.small_button("削除").clicked() {
                    remove = Some(i);
                }
                ui.end_row();
            }
        });
    }
    if let Some(i) = remove {
        rules.remove(i);
    }
    if ui.button("＋ 追加").clicked() {
        rules.push(ScopeRule::default());
    }
}
