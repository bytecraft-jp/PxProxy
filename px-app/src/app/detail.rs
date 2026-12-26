//! 選択した通信の読み込み、リクエストとレスポンスの表示、画面内検索。

mod timing;
mod websocket;

use std::ops::Range;

use egui::text::{CCursor, LayoutJob};
use egui::{Align, Key, KeyboardShortcut, Modifiers, RichText};
use px_store::{Finding, FlowSource, FlowSummary, Reader, Timing};

use super::codec_window::{Selection, selection_menu, show_keeping_selection};
use timing::timing_bar;
use websocket::{WsView, ws_pane};
use super::copy_save::{self, SaveRequest, SavePart};
use super::split_pane;
use super::style::{severity_color, yellow};
use super::PxApp;
use crate::syntax_highlight::{self, MAX_MATCHES, Theme};
use crate::display_format;
use crate::message_view::{self, RenderedMessage};

pub(super) const SEARCH_KEY: KeyboardShortcut = KeyboardShortcut::new(Modifiers::CTRL, Key::F);

/// Body の表示方法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ViewMode {
    Preview,
    Pretty,
    Raw,
}

impl ViewMode {
    pub(super) const ALL: [ViewMode; 3] = [Self::Preview, Self::Pretty, Self::Raw];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Preview => "プレビュー",
            Self::Pretty => "整形",
            Self::Raw => "Raw",
        }
    }

    pub(super) fn available(self, r: &RenderedMessage) -> bool {
        match self {
            Self::Preview => r.image.is_some(),
            Self::Pretty => r.pretty.is_some(),
            Self::Raw => true,
        }
    }

    /// 希望の表示が使えなければ近いものにする。
    pub(super) fn resolve(self, r: &RenderedMessage) -> Self {
        let order: &[Self] = match self {
            Self::Pretty => &[Self::Pretty, Self::Preview, Self::Raw],
            Self::Preview => &[Self::Preview, Self::Pretty, Self::Raw],
            Self::Raw => &[Self::Raw],
        };
        *order.iter().find(|m| m.available(r)).unwrap_or(&Self::Raw)
    }
}

/// 表示中テキストの一致箇所とハイライトのキャッシュ。
struct Painted {
    /// (編集前を表示, 表示方法, 検索語)
    text_key: (bool, ViewMode, String),
    matches: Vec<Range<usize>>,
    /// (現在の一致, 色とフォント)
    job_key: Option<(Option<usize>, Theme)>,
    job: LayoutJob,
}

pub(super) struct Detail {
    pub(super) id: i64,
    /// 一覧の行（時刻・所要時間・Body の切り詰めなど）
    summary: FlowSummary,
    /// パッシブチェックの検出（重い順）
    findings: Vec<Finding>,
    /// 記録した Body の長さ [Request, Response]（切り詰めの表示用）
    kept: [usize; 2],
    /// [Request, Response]
    sides: [RenderedMessage; 2],
    /// Intercept で編集された場合の編集前 [Request, Response]
    originals: [Option<RenderedMessage>; 2],
    /// 編集前を表示するか
    show_orig: [bool; 2],
    painted: [Option<Painted>; 2],
    /// WebSocket に切り替わった通信なら、そのメッセージ
    ws: Option<WsView>,
    /// HTTP ではなく WebSocket のメッセージを表示中
    show_ws: bool,
    /// 所要時間の内訳（測っていない通信は None）
    timing: Option<Timing>,
}

impl Detail {
    fn from_flow(reader: &Reader, flow: px_store::FlowDetail) -> Self {
        let id = flow.summary.id;
        let request = message_view::render_message(&flow.req_head, &flow.req_body, &format!("{id}/req"));
        let response = match &flow.res_head {
            Some(h) => message_view::render_message(h, &flow.res_body, &format!("{id}/res")),
            None if flow.summary.source == FlowSource::Tunnel => message_view::RenderedMessage::plain(
                "[TLS パススルー] 復号せずにそのまま中継したため、中身は記録していません".into(),
            ),
            None => message_view::RenderedMessage::plain(flow.summary.error.clone().map(|e| format!("[エラー] {e}")).unwrap_or_default()),
        };
        let originals = [
            flow.orig_request.as_ref().map(|(h, b)| message_view::render_message(h, b, &format!("{id}/req-orig"))),
            flow.orig_response.as_ref().map(|(h, b)| message_view::render_message(h, b, &format!("{id}/res-orig"))),
        ];
        let findings = reader.findings_of(id).unwrap_or_default();
        let ws = (flow.summary.status == Some(101)).then(|| reader.ws_messages(id, 0).unwrap_or_default());
        let kept = [flow.req_body.len(), flow.res_body.len()];
        let show_ws = ws.as_ref().is_some_and(|m| !m.is_empty());
        Self {
            id,
            summary: flow.summary,
            findings,
            kept,
            sides: [request, response],
            originals,
            show_orig: [false; 2],
            painted: [None, None],
            ws: ws.map(WsView::new),
            show_ws,
            timing: flow.timing,
        }
    }

    /// 記録が増えたら WebSocket のメッセージを読み足す。
    pub(super) fn refresh_ws(&mut self, reader: &Reader) {
        let Some(ws) = &mut self.ws else { return };
        match reader.ws_messages(self.id, ws.last_id) {
            Ok(more) => ws.append(more),
            Err(e) => tracing::warn!("websocket messages: {e}"),
        }
    }

    pub(super) fn image_uris(&self) -> impl Iterator<Item = &str> {
        self.sides
            .iter()
            .chain(self.originals.iter().flatten())
            .filter_map(|s| s.image.as_ref().map(|i| i.uri.as_str()))
    }

    fn shown(&self, i: usize) -> &RenderedMessage {
        match &self.originals[i] {
            Some(o) if self.show_orig[i] => o,
            _ => &self.sides[i],
        }
    }

    fn text(&self, i: usize, mode: ViewMode) -> &str {
        let r = self.shown(i);
        match (mode, &r.pretty) {
            (ViewMode::Pretty, Some(p)) => p,
            _ => &r.text,
        }
    }

    /// 検索語・表示が変わったら一致箇所を数え直す。プレビュー表示中は検索しない。
    fn update_matches(&mut self, i: usize, mode: ViewMode, query: &str) {
        let key = (self.show_orig[i], mode, query.to_string());
        if self.painted[i].as_ref().is_some_and(|p| p.text_key == key) {
            return;
        }
        let matches = if query.is_empty() || mode == ViewMode::Preview {
            Vec::new()
        } else {
            syntax_highlight::find_matches(self.text(i, mode), query)
        };
        self.painted[i] = Some(Painted { text_key: key, matches, job_key: None, job: LayoutJob::default() });
    }

    fn matches(&self, i: usize) -> &[Range<usize>] {
        self.painted[i].as_ref().map_or(&[], |p| &p.matches)
    }

    /// ハイライト済みの (LayoutJob, 表示テキスト, 一致箇所)。`update_matches` の後に呼ぶ。
    fn painted(
        &mut self,
        i: usize,
        mode: ViewMode,
        current: Option<usize>,
        theme: &Theme,
    ) -> (&LayoutJob, &str, &[Range<usize>]) {
        let key = Some((current, theme.clone()));
        let r = match &self.originals[i] {
            Some(o) if self.show_orig[i] => o,
            _ => &self.sides[i],
        };
        let text = match (mode, &r.pretty) {
            (ViewMode::Pretty, Some(p)) => p,
            _ => &r.text,
        };
        let p = self.painted[i].as_mut().expect("update_matches first");
        if p.job_key != key {
            let syntax = r.syntax_for(mode == ViewMode::Pretty);
            p.job = syntax_highlight::layout_job(text, r.body_start, syntax, &p.matches, current, theme);
            p.job_key = key;
        }
        (&p.job, text, &p.matches)
    }
}

/// 詳細ペインの検索状態。案件内で行を移っても残す。
#[derive(Default)]
pub(super) struct DetailSearch {
    query: String,
    /// Request → Response の順に通した一致の番号
    current: usize,
    /// 次のフレームで現在の一致までスクロールする
    scroll: bool,
    focus: bool,
}

impl DetailSearch {
    pub(super) fn focus(&mut self) {
        self.focus = true;
    }

    /// 表示する行が変わったら先頭の一致に戻る。
    pub(super) fn reset_position(&mut self) {
        self.current = 0;
        self.scroll = !self.query.is_empty();
    }
}

impl PxApp {
    pub(super) fn select_flow(&mut self, id: i64) {
        self.selected_flow_id = Some(id);
        if self.detail.as_ref().is_some_and(|d| d.id == id) {
            return;
        }
        let Some(reader) = &self.reader else { return };
        match reader.detail(id) {
            Ok(Some(d)) => {
                let detail = Detail::from_flow(reader, d);
                self.forget_detail_images();
                self.detail = Some(detail);
                self.text_selection = None;
                self.detail_search.reset_position();
            }
            Ok(None) => self.detail = None,
            Err(e) => self.status_message = format!("詳細の読み込みに失敗: {e}"),
        }
    }

    /// 表示を切り替えたら前の画像をデコード済みキャッシュから捨てる。
    pub(super) fn forget_detail_images(&self) {
        if let Some(d) = &self.detail {
            for uri in d.image_uris() {
                self.egui_ctx.forget_image(uri);
            }
        }
    }

    pub(super) fn detail_pane(&mut self, ui: &mut egui::Ui) {
        let (mut save, mut show_html) = (None, None);
        self.detail_body(ui, &mut save, &mut show_html);
        if let Some(req) = save {
            self.save_message(req);
        }
        if let Some((url, html, online)) = show_html {
            self.show_html(url, &html, online);
        }
    }

    fn detail_body(&mut self, ui: &mut egui::Ui, save: &mut Option<SaveRequest>, show_html: &mut Option<(String, message_view::HtmlBody, bool)>) {
        let Self { detail, detail_search: search, preferred_view_modes: view_pref, codec_window: codec, text_selection: selection, .. } = self;
        let Some(d) = detail else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("行を選択するとリクエスト/レスポンスを表示します").weak()));
            return;
        };
        let modes: [ViewMode; 2] = std::array::from_fn(|i| view_pref[i].resolve(d.shown(i)));

        // ---- 日時・所要時間・記録の注記・検出
        info_bar(ui, d);
        if d.show_ws
            && let Some(ws) = &mut d.ws
        {
            ws_pane(ui, ws, selection);
            return;
        }

        // ---- 検索バー
        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut search.query)
                    .hint_text("🔍 Request / Response 内を検索 (Ctrl+F)")
                    .desired_width(280.0),
            );
            if std::mem::take(&mut search.focus) {
                edit.request_focus();
            }
            if edit.changed() {
                search.reset_position();
            }
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            for (i, &mode) in modes.iter().enumerate() {
                d.update_matches(i, mode, &search.query);
            }
            let total = d.matches(0).len() + d.matches(1).len();
            let shift = ui.input(|i| i.modifiers.shift);
            let prev = ui.add_enabled(total > 0, egui::Button::new("▲").small()).on_hover_text("前へ (Shift+Enter)").clicked();
            let next = ui.add_enabled(total > 0, egui::Button::new("▼").small()).on_hover_text("次へ (Enter)").clicked();
            if total > 0 && (prev || next || enter) {
                let back = prev || (enter && shift);
                search.current = if back { (search.current + total - 1) % total } else { (search.current + 1) % total };
                search.scroll = true;
            }
            if enter {
                // Enter で続けて次へ進めるようにフォーカスを戻す
                edit.request_focus();
            }
            if total > 0 {
                search.current = search.current.min(total - 1);
                let capped = if d.matches(0).len() >= MAX_MATCHES || d.matches(1).len() >= MAX_MATCHES { "+" } else { "" };
                ui.label(format!("{} / {total}{capped}", search.current + 1));
            } else if !search.query.is_empty() {
                ui.label(RichText::new("見つかりません").weak());
            }
            ui.separator();
            if ui.button("デコード…").on_hover_text("選択中のテキストをエンコード / デコード（右クリックからも）").clicked() {
                codec.open_with(selection.as_ref());
            }
        });
        ui.add_space(2.0);

        // ---- Request / Response
        let n0 = d.matches(0).len();
        let total = n0 + d.matches(1).len();
        let current_in = |i: usize| -> Option<usize> {
            let c = (total > 0).then_some(search.current)?;
            match i {
                0 => (c < n0).then_some(c),
                _ => c.checked_sub(n0),
            }
        };
        let theme = Theme {
            font: egui::TextStyle::Monospace.resolve(ui.style()),
            dark: ui.visuals().dark_mode,
            plain: ui.visuals().text_color(),
        };
        let mut open_codec = false;

        split_pane::columns(ui, "detail", |cols| {
            for (i, (ui, title)) in cols.iter_mut().zip(["Request", "Response"]).enumerate() {
                ui.horizontal(|ui| {
                    ui.strong(title);
                    if d.originals[i].is_some() {
                        ui.separator();
                        if ui.selectable_label(!d.show_orig[i], "編集後").clicked() {
                            d.show_orig[i] = false;
                        }
                        if ui.selectable_label(d.show_orig[i], RichText::new("編集前").color(yellow(ui))).clicked() {
                            d.show_orig[i] = true;
                        }
                    }
                    let side = d.shown(i);
                    let available: Vec<ViewMode> = ViewMode::ALL.into_iter().filter(|m| m.available(side)).collect();
                    if available.len() > 1 {
                        ui.separator();
                        for m in available {
                            if ui.selectable_label(modes[i] == m, m.label()).clicked() {
                                view_pref[i] = m;
                            }
                        }
                    }
                    ui.separator();
                    if ui.small_button("コピー").on_hover_text("表示中のテキストをコピー").clicked() {
                        ui.ctx().copy_text(d.text(i, modes[i]).to_owned());
                    }
                    let base = SaveRequest { id: d.id, side: i, original: d.show_orig[i], what: SavePart::Decoded };
                    copy_save::save_menu(ui, base, save);
                    if i == 1
                        && let Some(html) = &d.shown(i).html
                        && let Some(online) = html_button(ui)
                    {
                        let s = &d.summary;
                        *show_html = Some((crate::html_viewer::page_url(&s.scheme, &s.host, s.port, &s.target), html.clone(), online));
                    }
                });
                let scroll_id = (title, d.show_orig[i], modes[i]);
                egui::ScrollArea::both().id_salt(scroll_id).auto_shrink(false).show(ui, |ui| {
                    if modes[i] == ViewMode::Preview
                        && let Some(img) = &d.shown(i).image
                    {
                        image_view(ui, &d.shown(i).head, img);
                        return;
                    }
                    let current = current_in(i);
                    let (job, mut text, matches) = d.painted(i, modes[i], current, &theme);
                    let mut layouter =
                        |ui: &egui::Ui, _: &dyn egui::TextBuffer, _wrap: f32| ui.fonts_mut(|f| f.layout_job(job.clone()));
                    let edit = egui::TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .code_editor()
                        .layouter(&mut layouter);
                    let out = show_keeping_selection(ui, scroll_id, edit);
                    open_codec |= selection_menu(&out, text, None, selection);
                    if search.scroll
                        && let Some(c) = current
                        && let Some(hit) = matches.get(c)
                    {
                        let char_index = text[..hit.start].chars().count();
                        let rect = out.galley.pos_from_cursor(CCursor::new(char_index)).translate(out.galley_pos.to_vec2());
                        ui.scroll_to_rect(rect.expand(16.0), Some(Align::Center));
                        search.scroll = false;
                    }
                });
            }
        });
        if open_codec {
            codec.open_with(selection.as_ref());
        }
    }
}

/// 詳細ペインの先頭の 1 行: 日時・所要時間・Body の切り詰め・パッシブチェックの検出・HTTP / WebSocket の切り替え。
fn info_bar(ui: &mut egui::Ui, d: &mut Detail) {
    let s = &d.summary;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("#{}", s.id)).strong());
        ui.label(display_format::format_datetime(s.started_at_us)).on_hover_text("リクエストを受け取った時刻（ローカル時刻）");
        match &d.timing {
            Some(t) => timing_bar(ui, t, s.duration_us),
            None => {
                ui.label(RichText::new(format!("{} ms", s.duration_us / 1000)).weak()).on_hover_text("所要時間");
            }
        }
        for (bit, side, len, kept) in [
            (px_store::TRUNCATED_REQUEST, "Request", s.req_body_len, d.kept[0]),
            (px_store::TRUNCATED_RESPONSE, "Response", s.res_body_len, d.kept[1]),
        ] {
            if s.truncated & bit != 0 {
                ui.separator();
                ui.label(RichText::new(format!("{side} の Body は先頭 {} のみ記録（全体 {}）", display_format::human_size(kept as i64), display_format::human_size(len))).color(yellow(ui)))
                    .on_hover_text("「診断対象 / ルール」の「記録する Body の上限」を超えたため、通信はそのまま流し、先頭だけを記録しました");
            }
        }
        if let Some(worst) = d.findings.first().map(|f| f.severity) {
            ui.separator();
            let label = RichText::new(format!("⚠ 検出 {} 件", d.findings.len())).color(severity_color(ui, worst));
            ui.label(label).on_hover_ui(|ui| {
                for f in &d.findings {
                    let title = px_store::passive::check(&f.check).map_or(f.check.as_str(), |c| c.title);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("[{}]", f.severity.label())).color(severity_color(ui, f.severity)));
                        ui.label(format!("{title}: {}", f.detail));
                    });
                }
            });
        }
        if let Some(ws) = &d.ws {
            ui.separator();
            if ui.selectable_label(!d.show_ws, "HTTP").clicked() {
                d.show_ws = false;
            }
            if ui.selectable_label(d.show_ws, format!("WebSocket ({})", ws.messages.len())).clicked() {
                d.show_ws = true;
            }
        }
    });
}

/// HTML のレスポンスを別ウィンドウで表示するボタン。押されたら対象に接続するか（右クリックのメニューで選んだとき）を返す。
pub(super) fn html_button(ui: &mut egui::Ui) -> Option<bool> {
    let button = ui.small_button("画面で表示").on_hover_text(
        "HTML を別ウィンドウ（WebView2）で表示します。対象には通信せず、CSS・画像・JS は案件のログに記録したものを使います\
         （記録に無いものは表示されません）。F12 で開発者ツール。\n右クリック: 対象に接続して表示",
    );
    let mut online = button.clicked().then_some(false);
    button.context_menu(|ui| {
        if ui.button("記録から表示（対象に通信しない）").clicked() {
            online = Some(false);
            ui.close();
        }
        ui.separator();
        if ui
            .button(RichText::new("対象に接続して表示…").color(egui::Color32::from_rgb(0xd0, 0x40, 0x40)))
            .on_hover_text("CSS・画像・JS などを、プロキシ経由で対象から取得します。診断の許可期間・時間帯の中だけ使ってください")
            .clicked()
        {
            online = Some(true);
            ui.close();
        }
    });
    online
}

/// ヘッダ + 画像プレビュー。原寸より大きくはせず、ペイン幅に収まるよう縮小する。
pub(super) fn image_view(ui: &mut egui::Ui, head: &str, img: &message_view::ImagePreview) {
    ui.add(egui::Label::new(RichText::new(head.trim_end()).monospace()).selectable(true));
    ui.add_space(4.0);
    let dims = img.size.map(|(w, h)| format!("  {w}×{h}")).unwrap_or_default();
    ui.label(RichText::new(format!("{}{dims}  {}", img.mime, display_format::human_size(img.bytes.len() as i64))).weak());
    ui.add_space(4.0);
    egui::Frame::new().fill(ui.visuals().extreme_bg_color).inner_margin(8.0).show(ui, |ui| {
        ui.add(
            egui::Image::new(egui::ImageSource::Bytes { uri: img.uri.clone().into(), bytes: img.bytes.clone().into() })
                .fit_to_original_size(1.0)
                .max_width(ui.available_width()),
        );
    });
}
