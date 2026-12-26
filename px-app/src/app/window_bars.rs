//! 画面の上下の枠（メニュー・ツールバー・タブ・ステータスバー）。

use egui::{Color32, RichText};
use px_proxy::CertAuthority;

use super::project::{NewProjectForm, project_display_name};
use super::style::{GREEN, yellow};
use super::{PxApp, Tab};

impl PxApp {
    pub(super) fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let has_project = self.project.is_some();
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("案件", |ui| {
                if ui.button("新規作成…").clicked() {
                    self.new_project_form = Some(NewProjectForm::new());
                }
                if ui.button("開く…").clicked() {
                    self.menu_open_project();
                }
                ui.add_enabled_ui(!self.recent_projects.is_empty(), |ui| {
                    ui.menu_button("最近の案件", |ui| {
                        let mut open = None;
                        for p in &self.recent_projects {
                            if ui.button(project_display_name(p)).on_hover_text(p.display().to_string()).clicked() {
                                open = Some(p.clone());
                            }
                        }
                        if let Some(p) = open {
                            self.open_project_dir(p);
                        }
                    });
                });
                ui.separator();
                let idle = !self.task_running();
                if ui
                    .add_enabled(has_project && idle, egui::Button::new("zip にエクスポート…"))
                    .on_disabled_hover_text("案件を開いていないか、他のエクスポート / インポートを実行中です")
                    .clicked()
                {
                    self.menu_export_zip();
                }
                if ui
                    .add_enabled(idle, egui::Button::new("zip からインポート…"))
                    .on_disabled_hover_text("他のエクスポート / インポートを実行中です")
                    .clicked()
                {
                    self.menu_import_zip();
                }
                ui.separator();
                if ui
                    .add_enabled(has_project && idle, egui::Button::new("HAR にエクスポート…（すべての通信）"))
                    .on_hover_text("記録したすべての通信を書き出します（TLS パススルーは除く）。一部だけなら「ログ」の一覧の上の「HAR に保存…」を使います")
                    .clicked()
                {
                    self.menu_export_har_all();
                }
                if ui
                    .add_enabled(has_project && idle, egui::Button::new("HAR をインポート…"))
                    .on_hover_text("ブラウザの開発者ツールなどで保存した HAR の通信を、この案件に追加します")
                    .clicked()
                {
                    self.menu_import_har();
                }
                ui.separator();
                if ui
                    .add_enabled(has_project, egui::Button::new("診断対象外の通信を削除…"))
                    .on_hover_text("「診断対象 / ルール」の設定で判定します（確認してから削除します）")
                    .clicked()
                {
                    self.request_delete_out_of_scope();
                }
                ui.separator();
                if ui.add_enabled(has_project, egui::Button::new("案件を閉じる")).clicked() {
                    self.close_project();
                }
            });
            ui.menu_button("表示", |ui| self.view_menu(ui));
            ui.menu_button("CA", |ui| {
                if ui.button("CA 証明書を保存…").clicked() {
                    self.menu_save_ca();
                }
            });
            ui.menu_button("ツール", |ui| {
                if ui.button("エンコード / デコード…").clicked() {
                    self.codec_window.open_with(self.text_selection.as_ref());
                }
            });
            ui.separator();
            if let Some(project) = &self.project {
                let name = &project.manifest().name;
                ui.add(egui::Label::new(RichText::new(format!("案件  {name}")).strong()).truncate())
                    .on_hover_text(project.dir().display().to_string());
            } else {
                ui.weak("案件未選択");
            }
        });
    }

    pub(super) fn toolbar(&mut self, ui: &mut egui::Ui) {
        let has_project = self.project.is_some();
        let running = self.proxy.is_some();
        let dark = ui.visuals().dark_mode;
        let accent = if running {
            if dark { GREEN } else { Color32::from_rgb(14, 110, 68) }
        } else {
            ui.visuals().text_color()
        };
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let state = if running { "● 待受中" } else { "○ 待受停止中" };
            ui.label(RichText::new(state).strong().color(accent)).on_hover_text(
                "プロキシの待受状態です。停止しても、アプリからの送信や通信済みのログの閲覧は可能です。"
            );
            if let Some(proxy) = &self.proxy {
                ui.monospace(proxy.local_addr().to_string()).on_hover_text("現在の待受アドレス");
                if ui.button("■ プロキシ停止").on_hover_text("新しい接続の受付を停止します。アプリからの送信は停止しません。").clicked() {
                    self.stop_proxy();
                }
            } else {
                ui.add(egui::TextEdit::singleline(&mut self.listen_addr).desired_width(144.0)
                    .hint_text("待受アドレス").font(egui::TextStyle::Monospace)).on_hover_text("待受アドレスとポート番号");
                if ui.add_enabled(has_project, egui::Button::new("▶ プロキシ開始"))
                    .on_disabled_hover_text("先に案件を作成するか開いてください").clicked() {
                    self.start_proxy();
                }
            }
            ui.add_enabled_ui(has_project, |ui| self.browser_menu(ui));
            ui.separator();
            let intercepting = self.proxy_ctx.interceptor().is_enabled();
            let (label, color) = match intercepting {
                true => ("インターセプト ON", yellow(ui)),
                false => ("インターセプト OFF", ui.visuals().text_color()),
            };
            if ui.add_enabled(has_project, egui::Button::selectable(intercepting, RichText::new(label).color(color)))
                .on_hover_text("停止中も設定できます。新しい接続を受け付けるのは待受中だけです。").clicked() {
                self.set_intercept(!intercepting);
            }
        });
    }

    pub(super) fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let running = self.proxy.is_some();
        let held = self.intercept.held.len();
        let intercept = if held > 0 {
            RichText::new(format!("インターセプト ({held})")).color(yellow(ui)).strong()
        } else {
            RichText::new("インターセプト")
        };
        let repeater = match self.repeater.len() {
            0 => RichText::new("再送信"),
            n => RichText::new(format!("再送信 ({n})")),
        };
        let comparer = match self.comparer.len() {
            0 => RichText::new("データ比較"),
            n => RichText::new(format!("データ比較 ({n}/2)")),
        };
        let dark = ui.visuals().dark_mode;
        let blue = if dark { Color32::from_rgb(142, 199, 255) } else { Color32::from_rgb(26, 87, 154) };
        let amber = yellow(ui);
        let groups: &[&[(Tab, RichText, &str)]] = &[
            &[
                (Tab::History, RichText::new("ログ"), "記録した通信を絞り込み、一覧・サイトマップ・通信分析で見る"),
                (Tab::Intercept, intercept, "保留中の通信を確認する"),
            ],
            &[
                (Tab::Repeater, repeater, "リクエストを編集して再送信する"),
                (Tab::Intruder, RichText::new(if self.intruder.running() { "連続送信 …" } else { "連続送信" }), "連続送信の設定と実行履歴を見る"),
            ],
            &[
                (Tab::Findings, RichText::new("検出"), "記録した通信から見つかった項目を見る"),
                (Tab::AccessCheck, RichText::new(if self.access_check.running() { "権限チェック …" } else { "権限チェック" }), "権限チェックの設定と結果を見る"),
                (Tab::ActiveCheck, RichText::new(if self.active_check.running() { "能動チェック …" } else { "能動チェック" }), "能動チェックの設定と結果を見る"),
            ],
            &[
                (Tab::Endpoints, RichText::new("集計"), "エンドポイント別に通信を集計する"),
                (Tab::Comparer, comparer, "2 件のデータの差分を見る"),
            ],
            &[
                (Tab::Settings, RichText::new("診断対象 / ルール"), "診断の対象範囲とルールを設定する"),
                (Tab::Mock, RichText::new("ダミーサーバ"), "ダミーの応答を設定する"),
            ],
        ];
        let mut next = self.tab;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.spacing_mut().button_padding = egui::vec2(7.0, 5.0);
            let font = egui::TextStyle::Button.resolve(ui.style());
            let gap = ui.spacing().item_spacing.x;
            let padding = ui.spacing().button_padding.x * 2.0;
            for (i, group) in groups.iter().enumerate() {
                if i > 0 {
                    // 機能のまとまりを保って改行し、行頭の区切り線は省く。
                    let width = group.iter().map(|(_, label, _)| {
                        let text = ui.painter().layout_no_wrap(label.text().into(), font.clone(), blue);
                        text.size().x + padding + gap
                    }).sum::<f32>();
                    if ui.available_size_before_wrap().x < width + 12.0 {
                        ui.end_row();
                    } else {
                        ui.separator();
                    }
                }
                for (tab, label, tip) in *group {
                    // 「ログ」は一覧・サイトマップ・通信分析のどれを開いていても選択中にする
                    let selected = *tab == self.tab || *tab == Tab::History && self.tab.is_log();
                    let text = if selected { label.clone().strong() } else { label.clone() };
                    let button = egui::Button::selectable(selected, text)
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(0.0, 29.0));
                    let response = ui.add(button).on_hover_text(*tip);
                    if selected {
                        let rect = response.rect.shrink2(egui::vec2(4.0, 1.0));
                        ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], egui::Stroke::new(2.0, blue));
                    }
                    if response.clicked() && !selected {
                        next = if *tab == Tab::History { self.log_view } else { *tab };
                    }
                }
            }
        });
        if next != self.tab {
            self.tab = next;
            self.text_selection = None;
        }
        if matches!(self.tab, Tab::Intruder | Tab::Repeater) && running {
            ui.small("この画面からの送信はプロキシを停止しても続きます。");
        }
        if !running {
            match self.tab {
                Tab::Intercept => { ui.small("待受停止中のため、新しい接続は受け付けません。インターセプトの設定は変更できます。"); }
                Tab::Mock => { ui.small("停止中も設定変更とアプリ内の応答は可能です。ブラウザから新しい接続は受け付けません。"); }
                Tab::Repeater | Tab::Intruder | Tab::AccessCheck | Tab::ActiveCheck => {
                    ui.label(RichText::new("待受停止中でも送信は可能です。プロキシの停止では実行中の送信は止まりません。").small().color(amber));
                }
                _ => {}
            }
        }
    }

    /// 左にメッセージ、右に CA の場所。重ならないよう右を先に置き（幅の 4 割まで）、
    /// 左は残りの幅に収まらなければ末尾を省略する。省略した全文はマウスを乗せると出す。
    pub(super) fn status_bar(&mut self, ui: &mut egui::Ui) {
        let ca = format!("CA: {}", CertAuthority::default_cert_path().display());
        let ca_max = ui.available_width() * 0.4;
        egui::Sides::new().shrink_left().truncate().show(
            ui,
            |ui| {
                self.task_status(ui);
                ui.add(egui::Label::new(RichText::new(&self.status_message).small())).on_hover_text(&self.status_message);
            },
            |ui| {
                ui.scope(|ui| {
                    ui.set_max_width(ca_max);
                    ui.add(egui::Label::new(RichText::new(&ca).small().weak()).truncate()).on_hover_text(&ca);
                });
            },
        );
    }

    fn menu_save_ca(&mut self) {
        if let Some(dest) = rfd::FileDialog::new().set_title("CA 証明書を保存").set_file_name("pxproxy-ca.crt").save_file() {
            self.status_message = match std::fs::write(&dest, self.proxy_ctx.ca().ca_pem()) {
                Ok(()) => format!("CA 証明書を保存しました: {}（OS/ブラウザの信頼されたルートに登録してください）", dest.display()),
                Err(e) => format!("保存失敗: {e}"),
            };
        }
    }
}
