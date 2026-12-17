use crate::text_codec as codec;

const STEPS: [&str; 13] = ["URL 復号","Base64 復号","HTML 復号","Hex 復号","Unicode 復号","Shift_JIS → UTF-8",
    "EUC-JP → UTF-8","UNIX 秒 → UTC","UNIX ミリ秒 → UTC","URL 符号化","Base64 符号化","Hex 符号化","Unicode 符号化"];

fn apply(step: usize, b: &[u8]) -> Option<Vec<u8>> {
    let text = || std::str::from_utf8(b).ok();
    Some(match step {
        0 => codec::url_decode(b),
        1 => codec::base64_decode(text()?)?,
        2 => codec::html_decode(text()?).into_bytes(),
        3 => codec::hex_decode(text()?)?,
        4 => codec::unicode_unescape(text()?)?.into_bytes(),
        5|6 => {
            let encoding = if step == 5 { encoding_rs::SHIFT_JIS } else { encoding_rs::EUC_JP };
            encoding.decode_without_bom_handling_and_without_replacement(b)?.into_owned().into_bytes()
        }
        7|8 => {
            let t: i64 = text()?.trim().parse().ok()?;
            let nanos = i128::from(t) * if step == 7 { 1_000_000_000 } else { 1_000_000 };
            time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?.to_string().into_bytes()
        }
        9 => codec::url_encode(b,false).into_bytes(),
        10 => codec::base64_encode(b,false).into_bytes(),
        11 => b.iter().map(|v| format!("{v:02x}")).collect::<String>().into_bytes(),
        12 => codec::unicode_escape(text()?).into_bytes(),
        _ => return None,
    })
}

#[derive(Default)]
pub(super) struct Pipeline {
    steps: Vec<usize>,
    presets: std::collections::BTreeMap<String, Vec<usize>>,
    name: String,
    input: String,
    outputs: Vec<String>,
}

impl Pipeline {
    fn run(&mut self, input: &str) {
        self.outputs.clear();
        self.input = input.into();
        let mut bytes = input.as_bytes().to_vec();
        for &step in &self.steps {
            if bytes.len() > 1024 * 1024 {
                self.outputs.push("中間入力が 1 MiB を超えたため停止しました".into());
                break;
            }
            let Some(next) = apply(step, &bytes) else {
                self.outputs.push("変換できないため停止しました".into());
                break;
            };
            bytes = next;
            let out = std::str::from_utf8(&bytes).map_or_else(|_| {
                let mut s = String::new();
                crate::display_format::hexdump(&mut s, &bytes[..bytes.len().min(4096)]);
                s
            }, |s| px_store::truncate_str(s,super::MAX_CODEC_SHOWN).to_string());
            self.outputs.push(out);
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, input: &str) {
        ui.collapsing("連続変換",|ui| {
            let prev = self.steps.clone();
            ui.horizontal_wrapped(|ui| {
                ui.menu_button("手順を追加",|ui| {
                    for (i,name) in STEPS.iter().enumerate() {
                        if ui.button(*name).clicked() { self.steps.push(i); ui.close(); }
                    }
                });
                if ui.button("クリア").clicked() { self.steps.clear(); }
                if ui.button("URL → Base64").clicked() { self.steps = vec![0,1]; }
                if ui.button("Hex → Shift_JIS").clicked() { self.steps = vec![3,5]; }
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(140.).hint_text("プリセット名"));
                if ui.add_enabled(!self.name.trim().is_empty() && !self.steps.is_empty(),egui::Button::new("セッション内に保存")).clicked() {
                    self.presets.insert(self.name.clone(),self.steps.clone());
                }
                for (name,steps) in &self.presets {
                    if ui.button(name).clicked() { self.steps = steps.clone(); }
                }
            });
            for i in 0..self.steps.len() {
                let mut remove = false;
                ui.horizontal(|ui| {
                    ui.label(format!("{}   {}",i+1,STEPS[self.steps[i]]));
                    if i>0 && ui.small_button("↑").clicked() { self.steps.swap(i-1,i); }
                    if i+1<self.steps.len() && ui.small_button("↓").clicked() { self.steps.swap(i+1,i); }
                    remove = ui.small_button("削除").clicked();
                });
                if remove { self.steps.remove(i); break; }
            }
            if prev != self.steps || self.input != input { self.run(input); }
            for (i,out) in self.outputs.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.strong(format!("手順 {} の結果",i+1));
                    if ui.small_button("表示分をコピー").clicked() { ui.ctx().copy_text(out.clone()); }
                });
                ui.monospace(out);
            }
            ui.weak("各段の表示上限はテキスト 64 KiB、バイナリ 4 KiB");
        });
    }
}

#[test]
fn preserves_intermediate_bytes() {
    let mut p = Pipeline { steps:vec![3,5], ..Default::default() };
    p.run("82a0");
    assert_eq!(p.outputs[1],"あ");
    p.steps = vec![0,1];
    p.run("YQ%3D%3D");
    assert_eq!(p.outputs,["YQ==","a"]);
}
