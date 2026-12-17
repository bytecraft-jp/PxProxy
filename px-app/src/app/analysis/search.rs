use regex::bytes::{Regex, RegexBuilder};

const FIELDS: [&str; 7] = ["URL", "要求ヘッダー", "要求本文", "応答ヘッダー", "応答本文", "メモ", "WebSocket"];

#[derive(Clone)]
pub(super) struct Query {
    pub input: String,
    mode: usize,
    insensitive: bool,
    pub fields: [bool; 7],
}

impl Default for Query {
    fn default() -> Self {
        Self { input: String::new(), mode: 0, insensitive: true, fields: [true; 7] }
    }
}

impl Query {
    pub fn controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            for (i, name) in ["部分一致", "完全一致", "正規表現", "16進数"].iter().enumerate() {
                ui.selectable_value(&mut self.mode, i, *name);
            }
            if self.mode != 3 { ui.checkbox(&mut self.insensitive, "大小文字を無視"); }
            for (v, label) in self.fields.iter_mut().zip(FIELDS) { ui.checkbox(v, label); }
        });
        ui.add(egui::TextEdit::singleline(&mut self.input).desired_width(f32::INFINITY)
            .hint_text("検索語   例   apple AND orange OR pear AND NOT peach   （AND を先に評価）"));
    }

    pub fn compile(&self) -> Result<Matcher, String> {
        if !self.fields.contains(&true) { return Err("検索対象を選んでください".into()); }
        let mut groups = Vec::new();
        let mut count = 0;
        for group in self.input.trim().split(" OR ") {
            let mut terms = Vec::new();
            for term in group.split(" AND ") {
                count += 1;
                if count > 32 { return Err("検索語は32個までです".into()); }
                let negative = term.starts_with("NOT ");
                let t = term.strip_prefix("NOT ").unwrap_or(term);
                if t.is_empty() { return Err("検索語を入力してください".into()); }
                let pattern = match self.mode {
                    1 => format!(r"\A{}\z", regex::escape(t)),
                    2 => t.into(),
                    3 => crate::text_codec::hex_decode(t).filter(|v| !v.is_empty()).ok_or("16進数が不正です")?
                        .iter().map(|b| format!("\\x{b:02x}")).collect(),
                    _ => regex::escape(t),
                };
                let re = RegexBuilder::new(&pattern).unicode(self.mode != 3).case_insensitive(self.mode != 3 && self.insensitive)
                    .size_limit(2_000_000).build().map_err(|e| e.to_string())?;
                terms.push((negative, re));
            }
            groups.push(terms);
        }
        Ok(Matcher { groups, fields: self.fields, hex: self.mode == 3 })
    }
}

pub(super) struct Matcher {
    groups: Vec<Vec<(bool, Regex)>>,
    pub fields: [bool; 7],
    hex: bool,
}

impl Matcher {
    pub fn find(&self, fields: &[(usize, &[u8])]) -> Option<String> {
        'group: for terms in &self.groups {
            let mut preview = String::new();
            for (neg, re) in terms {
                let hit = fields.iter().filter(|(i, _)| self.fields[*i])
                    .find_map(|(i, bytes)| re.find(bytes).map(|m| (*i, *bytes, m.range())));
                if *neg == hit.is_some() { continue 'group; }
                if let Some((i, bytes, range)) = hit && preview.is_empty() {
                    let show = |b: &[u8]| if self.hex { b.iter().map(|x| format!("{x:02X} ")).collect() }
                        else { String::from_utf8_lossy(b).replace(['\n','\r'], " ") };
                    let start = range.start;
                    let end = range.end;
                    preview = format!("{}   {}【{}】{}", FIELDS[i], show(&bytes[start.saturating_sub(42)..start]),
                        show(&bytes[start..end.min(start + 96)]), show(&bytes[end..bytes.len().min(end + 42)]));
                }
            }
            return Some(preview);
        }
        None
    }
}

#[test]
fn match_across_fields() {
    let q = Query { input: "abc AND xyz AND NOT zzz OR other".into(), ..Default::default() };
    let m = q.compile().unwrap();
    assert!(m.find(&[(0,b"ABC"),(4,b"xyz")]).is_some());
    assert!(m.find(&[(0,b"ABC"),(4,b"xyz zzz")]).is_none());
    let hex = Query { mode: 3, input: "ff 00".into(), ..q };
    assert!(hex.compile().unwrap().find(&[(4,&[255,0])]).is_some());
}
