//! 通信時間の内訳とツールチップ。

use egui::{Color32, RichText};
use px_store::Timing;

/// 所要時間の内訳の段階: (名前, 説明, 色, 時間)。接続を再利用した段階は None。
fn timing_phases(t: &Timing) -> [(&'static str, &'static str, Color32, Option<i64>); 7] {
    [
        (
            "待ち",
            "クライアントからの受信・インターセプトで止めた時間・接続の空き待ち",
            Color32::from_rgb(150, 150, 150),
            Some(t.blocked_us),
        ),
        ("DNS", "名前解決", Color32::from_rgb(60, 180, 170), t.dns_us),
        ("接続", "TCP の接続（上流プロキシを使うなら CONNECT まで）", Color32::from_rgb(240, 150, 50), t.connect_us),
        ("TLS", "TLS のハンドシェイク", Color32::from_rgb(170, 110, 230), t.tls_us),
        ("送信", "リクエストの送信", Color32::from_rgb(90, 140, 240), Some(t.send_us)),
        (
            "待機 (TTFB)",
            "送り終えてからレスポンスのヘッドが届くまで（サーバの処理時間）",
            Color32::from_rgb(80, 190, 110),
            Some(t.wait_us),
        ),
        (
            "受信",
            "レスポンスの Body の受信（インターセプトでレスポンスを止めた時間を含む）",
            Color32::from_rgb(60, 150, 230),
            Some(t.receive_us),
        ),
    ]
}

fn format_ms(us: i64) -> String {
    if us < 10_000 { format!("{:.1} ms", us as f64 / 1000.0) } else { format!("{} ms", us / 1000) }
}

/// 所要時間と、その内訳を色分けした細い棒。マウスを乗せると段階ごとの時間を出す。
pub(super) fn timing_bar(ui: &mut egui::Ui, t: &Timing, total_us: i64) {
    const WIDTH: f32 = 120.0;
    let phases = timing_phases(t);
    let resp = ui
        .horizontal(|ui| {
            ui.label(RichText::new(format_ms(total_us)).weak());
            let h = ui.text_style_height(&egui::TextStyle::Body) * 0.5;
            let (rect, _) = ui.allocate_exact_size(egui::vec2(WIDTH, h), egui::Sense::hover());
            ui.painter().rect_filled(rect, 2.0, ui.visuals().faint_bg_color);
            let total = total_us.max(1) as f32;
            let mut x = rect.left();
            for (_, _, color, us) in phases {
                let w = us.unwrap_or(0) as f32 / total * WIDTH;
                if w > 0.0 {
                    let r = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(w.max(1.0), rect.height()));
                    ui.painter().rect_filled(r, 0.0, color);
                    x += w;
                }
            }
        })
        .response;
    resp.on_hover_ui(|ui| {
        ui.strong("所要時間の内訳");
        // ツールチップの中ではツールチップが出ないので、説明は列にする
        egui::Grid::new("timing").num_columns(4).spacing([12.0, 2.0]).show(ui, |ui| {
            for (name, tip, color, us) in phases {
                ui.label(RichText::new("■").color(color));
                ui.label(name);
                match us {
                    Some(us) => ui.label(format_ms(us)),
                    None => ui.label(RichText::new("接続を再利用").weak()),
                };
                ui.label(RichText::new(tip).small().weak());
                ui.end_row();
            }
            ui.label("");
            ui.strong("合計");
            ui.strong(format_ms(total_us));
            ui.end_row();
        });
    });
}
