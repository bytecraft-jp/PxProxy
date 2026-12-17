use crate::markup::{MarkupToken, tokenize_markup};
use serde_json::Value;
use std::sync::LazyLock;
use regex::Regex;

pub(super) fn html(text: &str) -> String {
    tokenize_markup(text, true).into_iter().filter_map(|t| match t {
        MarkupToken::Open { name, empty, .. } => Some(format!("<{}{}>", name.to_ascii_lowercase(), if empty { "/" } else { "" })),
        MarkupToken::Close { name, .. } => Some(format!("</{}>", name.to_ascii_lowercase())),
        _ => None,
    }).collect::<Vec<_>>().join("\n")
}

pub(super) fn normalize(v: &mut Value, ignore: &[&str], shape: bool) {
    match v {
        Value::Object(obj) => {
            obj.retain(|k, _| !ignore.contains(&k.as_str()));
            obj.sort_keys();
            for child in obj.values_mut() { normalize(child, ignore, shape); }
        }
        Value::Array(arr) => {
            for child in arr.iter_mut() { normalize(child, ignore, shape); }
            if shape {
                arr.sort_by_cached_key(Value::to_string);
                arr.dedup();
            }
        }
        _ if shape => *v = Value::String(match v {
            Value::Number(_) => "number", Value::String(_) => "text",
            Value::Bool(_) => "bool", _ => "null",
        }.into()),
        _ => {}
    }
}

#[derive(Default, Clone, PartialEq)]
pub(super) struct Options {
    mode: usize,
    space: bool,
    lines: bool,
    dates: bool,
    uuid: bool,
    keys: String,
    pub changes: bool,
}

impl Options {
    pub fn controls(&mut self, ui: &mut egui::Ui) -> bool {
        let before = self.clone();
        ui.horizontal_wrapped(|ui| {
            for (i, name) in ["全文", "JSON", "HTML 構造", "ヘッダー", "Cookie", "バイナリ"].iter().enumerate() {
                ui.selectable_value(&mut self.mode, i, *name);
            }
            ui.separator();
            ui.checkbox(&mut self.changes, "変更行のみ");
            if self.mode != 5 {
                ui.label("無視");
                ui.checkbox(&mut self.space, "空白");
                ui.checkbox(&mut self.lines, "改行");
                ui.checkbox(&mut self.dates, "日時");
                ui.checkbox(&mut self.uuid, "UUID");
                if matches!(self.mode, 1 | 3 | 4) {
                    ui.add(egui::TextEdit::singleline(&mut self.keys).hint_text("除外名をカンマ区切り").desired_width(170.0));
                }
            }
        });
        before != *self
    }

    pub fn render(&self, full: &str, head: &str, body: &str, bytes: impl FnOnce() -> Option<Vec<u8>>) -> String {
        let keys = self.keys.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        let mut out = match self.mode {
            1 => match serde_json::from_str(body) {
                Ok(mut v) => {
                    normalize(&mut v, &keys, false);
                    serde_json::to_string_pretty(&v).unwrap_or_default()
                }
                Err(e) => format!("JSON 解析失敗 {e}\n{body}"),
            },
            2 => html(body),
            3 | 4 => {
                let mut rows = vec![];
                for (name, value) in head.lines().skip(1).filter_map(|l| l.split_once(':')) {
                    let name = name.trim().to_ascii_lowercase();
                    if self.mode == 3 {
                        if !keys.iter().any(|k| k.eq_ignore_ascii_case(&name)) {
                            rows.push(format!("{name}: {}", value.trim()));
                        }
                    } else if matches!(name.as_str(), "cookie" | "set-cookie") {
                        for v in value.splitn(if name == "cookie" { usize::MAX } else { 1 }, ';') {
                            if !keys.contains(&v.split('=').next().unwrap_or("").trim()) { rows.push(v.trim().to_owned()); }
                        }
                    }
                }
                rows.sort();
                rows.join("\n")
            }
            5 => {
                let Some(bytes) = bytes() else { return "本文を取得できません".into() };
                let mut s = String::new();
                crate::display_format::hexdump(&mut s, &bytes);
                return s;
            }
            _ => full.to_owned(),
        };
        static UUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b").unwrap());
        static DATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)?|[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT)\b").unwrap());
        if self.dates { out = DATE.replace_all(&out, "[日時]").into_owned(); }
        if self.uuid { out = UUID.replace_all(&out, "[UUID]").into_owned(); }
        if self.space { out.retain(|c| !matches!(c, ' ' | '\t')); }
        if self.lines { out.retain(|c| !matches!(c, '\r' | '\n')); }
        out
    }
}

#[test]
fn ignores_nested_fields() {
    let o = Options { mode: 1, keys: "id".into(), ..Default::default() };
    assert_eq!(o.render("", "", r#"{"a":[{"id":1,"b":true}]}"#, || None), o.render("", "", r#"{"a":[{"b":true}]}"#, || None));
    assert_eq!(html("<b x='1'>text</b>"), "<b>\n</b>");
}
