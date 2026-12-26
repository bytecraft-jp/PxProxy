use super::{Mode, script_api, search::Matcher};
use super::super::structure;
use px_store::{Reader, header_value, truncate_str};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn decode<'a>(head: &str, body: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    header_value(head, "content-encoding").and_then(|e| px_store::decode_content(e, body).ok().flatten())
        .map_or_else(|| body.into(), Into::into)
}

pub(super) struct Row {
    pub id: i64,
    pub label: String,
    pub info: String,
    pub at: i64,
    pub duration: i64,
    pub parent: Option<i64>,
}

#[derive(Default)]
pub(super) struct Report {
    pub rows: Vec<Row>,
    pub groups: BTreeMap<String, Vec<usize>>,
    pub start: i64,
    pub span: f32,
    pub skipped: usize,
}

fn group_key(by: usize, body: &[u8], status: Option<u16>, ct: &str) -> String {
    let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
    match by {
        0 => format!("{} bytes • {}", body.len(), hash(body)),
        1 => match serde_json::from_slice(body) {
            Ok(mut v) => {
                structure::normalize(&mut v, &[], true);
                format!("JSON {}", hash(v.to_string().as_bytes()))
            }
            Err(_) => "JSON 以外".into(),
        },
        2 => {
            let tags = structure::html(&String::from_utf8_lossy(body));
            if tags.is_empty() { "タグなし".into() } else { format!("HTML {}", hash(tags.as_bytes())) }
        }
        3 => status.map_or("応答なし".into(), |s| s.to_string()),
        4 => ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase(),
        _ => format!("{} bytes", body.len()),
    }
}

#[derive(Default)]
struct Links {
    pages: HashMap<String, i64>,
    redirects: HashMap<String, i64>,
}

impl Links {
    fn register(&mut self, id: i64, url: &str, req: &str, res: &str, status: Option<u16>) -> (Option<i64>, String) {
        let redirect = self.redirects.remove(url);
        let parent = redirect.or_else(|| self.pages.get(header_value(req,"referer")?).copied());
        let kind = if redirect.is_some() { "転送" }
            else if header_value(req,"x-requested-with").is_some() || header_value(req,"sec-fetch-dest") == Some("empty") { "XHR / Fetch 候補" }
            else { header_value(req,"sec-fetch-dest").unwrap_or("通信") };
        if matches!(status, Some(301|302|303|307|308))
            && let Some(location) = header_value(res,"location")
            && let Some(next) = super::super::screen_map::resolve(url,location) {
            self.redirects.insert(next, id);
        }
        self.pages.insert(url.into(), id);
        (parent, format!("{kind} {}", parent.map_or(String::new(), |p| format!("← #{p}"))))
    }
}

pub(super) fn scan(reader: &Reader, ids: &[i64], mode: Mode, by: usize, matcher: Option<Matcher>, stop: &AtomicBool) -> Result<Report,String> {
    let mut out = Report::default();
    let mut links = Links::default();
    let request = matcher.as_ref().is_some_and(|m| m.fields[2]);
    let response = matcher.as_ref().is_some_and(|m| m.fields[4]) || (mode == Mode::Groups && !matches!(by,3|4)) || mode == Mode::ScriptApi;
    let recorded = if mode == Mode::ScriptApi { script_api::Recorded::load(reader)? } else { Default::default() };
    let mut listed = std::collections::HashSet::new();
    for &id in ids {
        if stop.load(Ordering::Relaxed) { return Err("中止".into()); }
        let Some(d) = reader.analysis_detail(id,request,response).map_err(|e| e.to_string())? else { out.skipped += 1; continue };
        let s = &d.summary;
        let url = format!("{}{}", px_store::url::origin(&s.scheme, &s.host, s.port), s.target);
        let req = String::from_utf8_lossy(&d.req_head);
        let res = String::from_utf8_lossy(d.res_head.as_deref().unwrap_or_default());
        let label = format!("#{id} {} {}  {}", s.method, truncate_str(&url, 240), s.status.unwrap_or_default());
        let mut parent = None;
        let info = match mode {
            Mode::Search => {
                let Some(m) = &matcher else { continue };
                let a = if request { decode(&req,&d.req_body) } else { Default::default() };
                let b = if response { decode(&res,&d.res_body) } else { Default::default() };
                let ws = if m.fields[6] && s.status == Some(101) { reader.ws_messages(id,0).map_err(|e| e.to_string())? } else { vec![] };
                let mut fields = vec![(0,url.as_bytes()),(1,d.req_head.as_slice()),(2,a.as_ref()),(3,d.res_head.as_deref().unwrap_or_default()),(4,b.as_ref()),(5,s.note.as_deref().unwrap_or("").as_bytes())];
                fields.extend(ws.iter().map(|w| (6,w.data.as_slice())));
                let Some(hit) = m.find(&fields) else { continue };
                hit
            }
            Mode::Groups => {
                let key = if !response { group_key(by, &[], s.status, s.content_type.as_deref().unwrap_or("不明")) }
                    else if d.res_head.is_none() { "応答なし".into() }
                    else if s.truncated & px_store::TRUNCATED_RESPONSE != 0 { format!("本文省略 #{id}") }
                    else { group_key(by, &decode(&res,&d.res_body), s.status, s.content_type.as_deref().unwrap_or("不明")) };
                out.groups.entry(key).or_default().push(out.rows.len());
                String::new()
            }
            Mode::Timeline => {
                let (p, text) = links.register(id, &url, &req, &res, s.status);
                parent = p;
                text
            }
            Mode::Cookies => {
                for (head, name) in [(&req,"cookie"),(&res,"set-cookie")] {
                    for (_, raw) in head.lines().filter_map(|l| l.split_once(':')).filter(|(n,_)| n.eq_ignore_ascii_case(name)) {
                        for cookie in raw.splitn(if name == "cookie" { usize::MAX } else { 1 }, ';') {
                            let Some((k, value)) = cookie.trim().split_once('=') else { continue };
                            let (v, attrs) = value.split_once(';').unwrap_or((value,""));
                            let key = format!("{} / {k}",s.host);
                            out.groups.entry(key).or_default().push(out.rows.len());
                            let digest = blake3::hash(v.as_bytes()).to_hex();
                            let info = format!("{} {name} {k} • 値の識別子 {} {}",crate::display_format::format_clock(s.started_at_us), &digest[..12], attrs);
                            out.rows.push(Row { id, label: label.clone(), info, at: s.started_at_us, duration:0, parent:None });
                        }
                    }
                }
                continue;
            }
            Mode::ScriptApi => {
                if !script_api::is_source(s.content_type.as_deref().unwrap_or(""), &s.target) { continue; }
                for api in script_api::extract(&String::from_utf8_lossy(&decode(&res,&d.res_body))) {
                    let Some((state, full)) = recorded.check(&url, &api.path) else { continue };
                    if !listed.insert((api.method, full.clone())) { continue; }
                    out.groups.entry(state.into()).or_default().push(out.rows.len());
                    out.rows.push(Row { id, label: format!("{} {full}", api.method.unwrap_or("（メソッド不明）")), info: format!("{state}  #{id} に記載"), at: s.started_at_us, duration: 0, parent: None });
                }
                continue;
            }
            Mode::Inspect => continue,
        };
        out.rows.push(Row { id, label, info, at:s.started_at_us, duration:s.duration_us.max(0), parent });
    }
    if mode == Mode::Timeline {
        out.rows.sort_by_key(|r| r.at);
        out.start = out.rows.first().map_or(0, |r| r.at);
        out.span = out.rows.iter().map(|r| r.at.saturating_add(r.duration)).max().unwrap_or(0).saturating_sub(out.start).max(1) as f32;
    }
    Ok(out)
}

#[test]
fn grouped_by_shape() {
    let key = |b| group_key(1, b, None, "");
    assert_eq!(key(br#"{"x":[1,2]}"#),key(br#"{"x":[3]}"#));
    assert_ne!(key(br#"{"x":[1]}"#),key(br#"{"y":[1]}"#));
}

#[test]
fn relative_redirect() {
    let mut links = Links::default();
    links.register(1,"https://example.org/foo", "", "HTTP/1.1 302 Found\r\nLocation: /ok\r\n", Some(302));
    assert_eq!(links.register(2,"https://example.org/ok","","",Some(200)).0, Some(1));
}
