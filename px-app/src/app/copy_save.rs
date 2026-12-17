//! 通信をクリップボード・ファイルへ書き出す（curl などのコード、URL、Body の保存）。

use px_store::FlowDetail;

use super::PxApp;
use crate::snippet::{self, Format};
use crate::display_format;

/// 右クリックメニューの「コピー」で選ばれたもの。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CopyAs {
    Url,
    Code(Format),
}

/// 「コピー」のサブメニュー。選ばれたら `out` に入れる。
pub(super) fn copy_menu(ui: &mut egui::Ui, out: &mut Option<CopyAs>) {
    ui.menu_button("コピー", |ui| {
        if ui.button("URL").clicked() {
            *out = Some(CopyAs::Url);
        }
        ui.separator();
        for f in Format::ALL {
            if ui.button(format!("{} として", f.label())).clicked() {
                *out = Some(CopyAs::Code(f));
            }
        }
    });
}

/// 保存する部分。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SavePart {
    /// Content-Encoding を展開した Body
    Decoded,
    /// 受信したままの Body（Transfer-Encoding だけ外したもの）
    Raw,
    /// ヘッダ + 受信したままの Body
    Message,
}

/// 詳細ペインの「保存…」で選ばれたもの。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SaveRequest {
    pub(super) id: i64,
    /// 0: Request, 1: Response
    pub(super) side: usize,
    /// Intercept の編集前を保存する
    pub(super) original: bool,
    pub(super) what: SavePart,
}

pub(super) fn save_menu(ui: &mut egui::Ui, base: SaveRequest, out: &mut Option<SaveRequest>) {
    ui.menu_button("保存…", |ui| {
        for (what, label, tip) in [
            (SavePart::Decoded, "Body を保存", "gzip などは展開して保存します"),
            (SavePart::Raw, "Body を受信したまま保存", "Content-Encoding を展開せずに保存します"),
            (SavePart::Message, "ヘッダと Body を保存", "受信したままのメッセージ全体を保存します"),
        ] {
            if ui.button(label).on_hover_text(tip).clicked() {
                *out = Some(SaveRequest { what, ..base });
            }
        }
    });
}

/// リクエストを URL / コードとしてクリップボードへ。ステータスバーに出す文を返す。
pub(super) fn copy_snippet(ctx: &egui::Context, req: &snippet::Request<'_>, what: CopyAs) -> String {
    let (text, label) = match what {
        CopyAs::Url => (snippet::url(req), "URL"),
        CopyAs::Code(f) => (snippet::render(req, f), f.label()),
    };
    ctx.copy_text(text);
    format!("{label} をクリップボードにコピーしました")
}

impl PxApp {
    fn load_flow_detail(&mut self, id: i64) -> Option<FlowDetail> {
        let reader = self.reader.as_ref()?;
        match reader.detail(id) {
            Ok(d) => d,
            Err(e) => {
                self.status_message = format!("詳細の読み込みに失敗: {e}");
                None
            }
        }
    }

    /// 記録した通信のリクエストを URL / コードとしてクリップボードへ。
    pub(super) fn copy_request(&mut self, id: i64, what: CopyAs) {
        let Some(d) = self.load_flow_detail(id) else { return };
        let s = &d.summary;
        let req = snippet::Request { scheme: &s.scheme, host: &s.host, port: s.port, head: &d.req_head, body: &d.req_body };
        self.status_message = copy_snippet(&self.egui_ctx, &req, what);
    }

    /// 詳細ペインのメッセージの Body（またはメッセージ全体）をファイルに保存する。
    pub(super) fn save_message(&mut self, req: SaveRequest) {
        let Some(d) = self.load_flow_detail(req.id) else { return };
        let orig = if req.side == 0 { &d.orig_request } else { &d.orig_response };
        let (head, body): (&[u8], &[u8]) = match (orig, req.side) {
            (Some((h, b)), _) if req.original => (h, b),
            (_, 0) => (&d.req_head, &d.req_body),
            _ => match &d.res_head {
                Some(h) => (h, &d.res_body),
                None => {
                    self.status_message = "レスポンスがありません".into();
                    return;
                }
            },
        };
        let head_text = String::from_utf8_lossy(head);
        let data: Vec<u8> = match req.what {
            SavePart::Message => [head, body].concat(),
            SavePart::Raw => body.to_vec(),
            SavePart::Decoded => {
                let encoding = px_store::header_value(&head_text, "content-encoding").unwrap_or_default().to_ascii_lowercase();
                match px_store::decode_content(&encoding, body) {
                    Ok(Some(d)) => d,
                    Ok(None) => body.to_vec(),
                    Err(e) => {
                        self.status_message = format!("{e}。「受信したまま保存」を使ってください");
                        return;
                    }
                }
            }
        };
        let s = &d.summary;
        let name = match req.what {
            SavePart::Message => format!("{}-{}.txt", s.id, if req.side == 0 { "request" } else { "response" }),
            _ => file_name(&s.target, px_store::header_value(&head_text, "content-type"), s.id, req.side),
        };
        let Some(dest) = rfd::FileDialog::new().set_title("保存").set_file_name(name).save_file() else { return };
        self.status_message = match std::fs::write(&dest, &data) {
            Ok(()) => format!("保存しました（{}）: {}", display_format::human_size(data.len() as i64), dest.display()),
            Err(e) => format!("保存に失敗: {e}"),
        };
    }
}

/// 保存するファイルの既定の名前。パスの最後の部分を使い、拡張子が無ければ Content-Type から付ける。
fn file_name(target: &str, content_type: Option<&str>, id: i64, side: usize) -> String {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    let last: String = last.chars().filter(|c| !r#"\/:*?"<>|"#.contains(*c) && !c.is_control()).collect();
    let stem = if last.is_empty() || side == 0 { format!("{id}-{}", if side == 0 { "request" } else { "response" }) } else { last };
    if stem.contains('.') {
        return stem;
    }
    let mime = content_type.unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let ext = match mime.as_str() {
        m if m.contains("json") => "json",
        m if m.contains("html") => "html",
        m if m.contains("xml") => "xml",
        "text/css" => "css",
        m if m.contains("javascript") => "js",
        "text/plain" => "txt",
        "text/csv" => "csv",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "application/x-www-form-urlencoded" => "txt",
        _ => "bin",
    };
    format!("{stem}.{ext}")
}

#[cfg(test)]
mod tests {
    use super::file_name;

    #[test]
    fn file_names() {
        assert_eq!(file_name("/img/logo.png?v=2", Some("image/png"), 3, 1), "logo.png");
        assert_eq!(file_name("/api/users", Some("application/json; charset=utf-8"), 3, 1), "users.json");
        assert_eq!(file_name("/", Some("text/html"), 3, 1), "3-response.html");
        assert_eq!(file_name("/upload", Some("image/png"), 7, 0), "7-request.png");
        assert_eq!(file_name("/a:b*c", None, 1, 1), "abc.bin");
    }
}
