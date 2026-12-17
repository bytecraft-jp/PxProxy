use crate::params::{Params,Kind,Field};
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::Value;
use px_store::{Reader, FlowDetail, header_value};
use super::traffic::decode;

#[derive(Default)]
pub(super) struct Inspector {
    data: Option<Snapshot>,
    view: usize,
    response: bool,
    filter: String,
    source_matches: Option<Vec<(usize,usize)>>,
    pool: Option<DescriptorPool>,
    message: String,
    decoded: Option<Result<Value,String>>,
    error: String,
}

struct Snapshot {
    id: i64,
    title: String,
    params: Vec<(Kind,String,String)>,
    graphql: Option<String>,
    sides: [Body;2],
}

struct Body {
    line: String,
    mime: String,
    bytes: Vec<u8>,
    text: String,
    json: Option<Value>,
    events: Vec<String>,
    lines: Vec<usize>,
}

impl Body {
    fn new(head: &str, body: &[u8]) -> Self {
        let bytes = decode(head,body).into_owned();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let mime = header_value(head,"content-type").unwrap_or("").to_owned();
        let events = if mime.contains("event-stream") || text.starts_with("data:") { events(&text) } else { Vec::new() };
        let json = serde_json::from_str(&text).ok();
        let lines = std::iter::once(0).chain(text.match_indices('\n').map(|(i,_)| i+1)).collect();
        Self { line:head.lines().next().unwrap_or("").into(), mime, bytes, text, json, events, lines }
    }
}

impl Snapshot {
    fn new(d: FlowDetail) -> Self {
        let head = String::from_utf8_lossy(&d.req_head);
        let req = Body::new(&head,&d.req_body);
        let res = Body::new(&String::from_utf8_lossy(d.res_head.as_deref().unwrap_or_default()),&d.res_body);
        let text = format!("{head}{}",req.text);
        let parsed = Params::parse(&text);
        let mut params = vec![];
        for kind in Kind::ALL {
            for (_,p) in parsed.of(kind) {
                params.push((kind, p.raw(&text,Field::Name).into(),p.raw(&text,Field::Value).into()));
            }
        }
        let graphql = crate::graphql::pretty_request(&req.mime,&req.text);
        let s = d.summary;
        let title = format!("#{} {} {}{}{}",s.id,s.method,s.host,s.target,if s.truncated != 0 { "（記録の一部を省略）" } else { "" });
        Self { id:s.id, title, params, graphql, sides:[req,res] }
    }
}

fn events(text: &str) -> Vec<String> {
    let mut result = vec![];
    let mut kind = "message";
    let mut id = "";
    let mut data = Vec::new();
    let normalized = text.trim_start_matches('\u{feff}').replace("\r\n","\n").replace('\r',"\n");
    for line in normalized.split_terminator('\n') {
        if line.is_empty() {
            if !data.is_empty() { result.push(format!("{kind}   id={id}\n{}",data.join("\n"))); }
            kind = "message";
            data.clear();
            continue;
        }
        let (key,val) = line.split_once(':').unwrap_or((line,""));
        let val = val.strip_prefix(' ').unwrap_or(val);
        match key {
            "id" if !val.contains('\0') => id = val,
            "event" if !val.is_empty() => kind = val,
            "data" => data.push(val),
            _ => {}
        }
    }
    if !data.is_empty() { result.push(format!("受信途中  {kind}   id={id}\n{}",data.join("\n"))); }
    result
}

fn tree(ui: &mut egui::Ui, key: &str, value: &Value, depth: usize) {
    if !value.is_object() && !value.is_array() {
        ui.monospace(format!("{key}  {}",px_store::truncate_str(&value.to_string(),4096)));
        return;
    }
    let label = match value {
        Value::Array(v) => format!("{key}  [ {} ]", v.len()),
        Value::Object(v) => format!("{key}  {{ {} }}", v.len()),
        _ => return,
    };
    egui::CollapsingHeader::new(label).id_salt(key).default_open(depth == 0).show(ui,|ui| {
        match value {
            Value::Array(v) => for (i,x) in v.iter().enumerate() { tree(ui,&i.to_string(),x,depth+1); },
            Value::Object(v) => for (k,x) in v { tree(ui,k,x,depth+1); },
            _ => {}
        }
    });
}

fn load_pool(path: &std::path::Path) -> Result<DescriptorPool,String> {
    let dir = path.parent().ok_or("定義ファイルの場所が不明です")?;
    let set = protox::compile([path],[dir]).map_err(|e| e.to_string())?;
    DescriptorPool::from_file_descriptor_set(set).map_err(|e| e.to_string())
}

fn parse_message(pool: &DescriptorPool, name: &str, bytes: &[u8]) -> Result<Value,String> {
    let desc = pool.get_message_by_name(name).ok_or("メッセージ型を選択してください")?;
    let msg = DynamicMessage::decode(desc,bytes).map_err(|e| e.to_string())?;
    serde_json::to_value(&msg).map_err(|e| e.to_string())
}

impl Inspector {
    pub fn show(&mut self, ui: &mut egui::Ui, reader: &Reader, selected: Option<i64>) {
        let Some(id) = selected else { ui.label("ログまたは分析結果で通信を選択してください"); return };
        if self.data.as_ref().is_none_or(|d| d.id != id) {
            self.data = match reader.analysis_detail(id,true,true) {
                Ok(Some(d)) => {
                    let mut snapshot = Snapshot::new(d);
                    if let Ok(flags) = reader.har_http2(id) {
                        for (body, h2) in snapshot.sides.iter_mut().zip(flags) {
                            if h2 { body.line = format!("HAR 原文 HTTP/2    表示用 {}", body.line); }
                        }
                    }
                    Some(snapshot)
                }
                Ok(None) => { ui.label("削除された通信です"); return; }
                Err(e) => { ui.label(e.to_string()); return; }
            };
            self.decoded = None;
            self.filter.clear();
            self.source_matches = None;
        }
        let Some(d) = &self.data else { return };
        ui.add(egui::Label::new(&d.title).truncate());
        ui.horizontal_wrapped(|ui| {
            for (i,name) in ["パラメータ","JSON ツリー","GraphQL","JS / ソース","SSE","Protocol Buffers"].iter().enumerate() {
                if ui.selectable_value(&mut self.view,i,*name).changed() {
                    self.response = matches!(i,3|4) || (i==1 && d.sides[0].json.is_none());
                    self.decoded = None;
                    self.source_matches = None;
                }
            }
            if !matches!(self.view,0|2) {
                ui.separator();
                let previous = self.response;
                ui.selectable_value(&mut self.response,false,"要求");
                ui.selectable_value(&mut self.response,true,"応答");
                if previous != self.response {
                    self.source_matches = None;
                    self.decoded = None;
                }
            }
        });
        let body = &d.sides[usize::from(self.response)];
        ui.weak(format!("{}    {}    {} bytes",body.line,body.mime,body.bytes.len()));
        if self.view == 3 {
            ui.horizontal(|ui| {
                if ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("行を文字列で絞り込み")).changed() {
                    self.source_matches = None;
                }
                if ui.button("ソース全文をコピー").clicked() { ui.ctx().copy_text(body.text.clone()); }
                ui.weak("長い行は最初の一致周辺を最大16 KiB表示");
            });
            let line = |i: usize| &body.text[body.lines[i]..body.lines.get(i+1).copied().unwrap_or(body.text.len())];
            let matches = self.source_matches.get_or_insert_with(|| {
                if self.filter.is_empty() { return vec![]; }
                (0..body.lines.len()).filter_map(|i| line(i).find(&self.filter).map(|pos| (i,pos))).collect()
            });
            let count = if self.filter.is_empty() { body.lines.len() } else { matches.len() };
            egui::ScrollArea::both().id_salt((id,self.response,&self.filter)).show_rows(ui,20.,count,|ui,range| {
                for i in range {
                    let (n,pos) = matches.get(i).copied().unwrap_or((i,0));
                    let s = line(n).trim_end();
                    let start = px_store::truncate_str(s,pos.saturating_sub(128)).len();
                    let visible = px_store::truncate_str(&s[start..],16384);
                    let prefix = if start > 0 { "…" } else { "" };
                    let suffix = if start + visible.len() < s.len() { "…" } else { "" };
                    let row = format!("{:6}  {prefix}{visible}{suffix}",n+1);
                    ui.add(egui::Label::new(egui::RichText::new(row).monospace()).extend());
                }
            });
            return;
        }
        egui::ScrollArea::both().id_salt((id,self.view,self.response)).show(ui,|ui| match self.view {
            0 => {
                if d.params.is_empty() { ui.weak("Query・Cookie・フォームの項目はありません"); }
                egui::Grid::new("params_read").striped(true).show(ui,|ui| {
                    for (kind,key,val) in &d.params {
                        ui.label(kind.label()); ui.strong(key); ui.monospace(val); ui.end_row();
                    }
                });
                if let Some(json) = &body.json { tree(ui,"本文",json,0); }
            }
            1 => if let Some(json) = &body.json { tree(ui,"$",json,0); } else { ui.label("JSON として読み取れません"); },
            2 => { ui.monospace(d.graphql.as_deref().unwrap_or("GraphQL の要求はありません")); }
            4 => {
                ui.strong(format!("{} イベント",body.events.len()));
                for (n,event) in body.events.iter().enumerate() {
                    ui.separator();
                    ui.monospace(format!("#{}   {event}",n+1));
                }
            }
            5 => {
                if ui.button(".proto を読み込む").clicked()
                    && let Some(path) = rfd::FileDialog::new().add_filter("Protocol Buffers",&["proto"]).pick_file() {
                    self.decoded = None;
                    self.pool = None;
                    match load_pool(&path) {
                        Ok(pool) => {
                            self.message = pool.all_messages().next().map(|m| m.full_name().into()).unwrap_or_default();
                            self.pool = Some(pool);
                            self.error.clear();
                        }
                        Err(e) => self.error = e,
                    }
                }
                if !self.error.is_empty() { ui.label(&self.error); }
                if let Some(pool) = &self.pool {
                    egui::ComboBox::from_label("メッセージ型").selected_text(&self.message).show_ui(ui,|ui| {
                        for m in pool.all_messages() {
                            if ui.selectable_value(&mut self.message,m.full_name().into(),m.full_name()).changed() { self.decoded = None; }
                        }
                    });
                    match self.decoded.get_or_insert_with(|| parse_message(pool,&self.message,&body.bytes)) {
                        Ok(value) => tree(ui,&self.message,value,0),
                        Err(e) => { ui.label(e.as_str()); }
                    }
                }
            }
            _ => {}
        });
    }
}

#[test]
fn multiline_events() {
    assert_eq!(events("id: 3\r\nevent: test\r\ndata: a\r\ndata:b\r\n\r\ndata: c\n\n"),["test   id=3\na\nb","message   id=3\nc"]);
}

#[test]
fn reads_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("demo.proto");
    std::fs::write(&path,r#"syntax="proto3"; message Demo { string name = 1; }"#).unwrap();
    let pool = load_pool(&path).unwrap();
    assert_eq!(parse_message(&pool,"Demo",b"\x0a\x02ok").unwrap()["name"], "ok");
}
