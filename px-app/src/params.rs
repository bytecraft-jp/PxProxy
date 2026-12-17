//! リクエストの QueryString・Cookie・form の Body を名前と値の組に分け、1 つずつ書き換える。
//! 元のテキストが正。書き換えるのは触った名前や値の範囲だけで、他のパラメータは 1 バイトも変えない
//! （重複した名前・`+` と `%20` の混在・わざと壊したエンコードなどを残すため）。

use std::ops::Range;

use crate::text_codec;

/// パラメータの置き場所。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Query,
    Cookie,
    Form,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Self::Query, Self::Cookie, Self::Form];

    pub fn label(self) -> &'static str {
        match self {
            Self::Query => "Query",
            Self::Cookie => "Cookie",
            Self::Form => "Body (form)",
        }
    }

    fn sep(self) -> u8 {
        match self {
            Self::Cookie => b';',
            _ => b'&',
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    Name,
    Value,
}

/// 表で入力した値を書き込むときのエンコード。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encoding {
    /// 区切り・空白・改行・非 ASCII など、そのままだと壊れる文字だけ %XX にする
    #[default]
    Minimal,
    /// 英数字と `-_.~` 以外をすべて %XX にする
    All,
    /// エンコードしない。表示も書き込みも生の値
    Raw,
}

impl Encoding {
    pub const ALL: [Encoding; 3] = [Self::Minimal, Self::All, Self::Raw];

    pub fn label(self) -> &'static str {
        match self {
            Self::Minimal => "最小限",
            Self::All => "英数字以外すべて",
            Self::Raw => "しない（生の値）",
        }
    }
}

/// `名前=値` 1 組。範囲はテキスト全体でのバイト位置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// 区切りを除いた `名前=値` 全体
    pub span: Range<usize>,
    pub name: Range<usize>,
    /// `=` が無ければ None
    pub value: Option<Range<usize>>,
}

impl Param {
    pub fn raw<'a>(&self, text: &'a str, field: Field) -> &'a str {
        match (field, &self.value) {
            (Field::Name, _) => &text[self.name.clone()],
            (Field::Value, Some(v)) => &text[v.clone()],
            (Field::Value, None) => "",
        }
    }
}

/// 同じ場所に並んだパラメータ（Query 全体・Cookie ヘッダ 1 行・Body 全体）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub kind: Kind,
    /// パラメータを並べた範囲（`?` の後ろ / Cookie ヘッダの値 / Body）
    pub region: Range<usize>,
    /// 最後のパラメータを消すときに一緒に消す範囲（Query は `?` から、Cookie はヘッダ行全体）
    whole: Range<usize>,
    pub params: Vec<Param>,
}

/// リクエストのテキストから読み取ったパラメータ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub groups: Vec<Group>,
    /// `?` が無いときに Query を足す位置（パスの末尾）
    path_end: Option<usize>,
    /// ヘッダの終わり（空行の先頭）。Cookie ヘッダを足す位置
    head_end: usize,
    /// リクエスト行の改行コード
    eol: &'static str,
}

impl Params {
    /// エディタのテキスト（ヘッド + Body）を読む。
    pub fn parse(text: &str) -> Self {
        let mut p = Self { groups: Vec::new(), path_end: None, head_end: text.len(), eol: "\n" };
        let mut form = false;
        let mut body_start = None;
        let mut pos = 0;
        for (i, line) in text.split_inclusive('\n').enumerate() {
            let start = pos;
            pos += line.len();
            let content = line.trim_end_matches(['\r', '\n']);
            if i == 0 {
                if line.ends_with("\r\n") {
                    p.eol = "\r\n";
                }
                p.request_line(start, content);
                continue;
            }
            if content.is_empty() {
                p.head_end = start;
                body_start = Some(pos);
                break;
            }
            let Some((name, value)) = content.split_once(':') else { continue };
            let name = name.trim();
            if name.eq_ignore_ascii_case("cookie") {
                let v_start = start + name_len(content) + 1;
                let v = &text[v_start..start + content.len()];
                let lead = v.len() - v.trim_start().len();
                let region = v_start + lead..v_start + v.trim_end().len();
                let params = split(text, region.clone(), Kind::Cookie);
                p.groups.push(Group { kind: Kind::Cookie, region, whole: start..pos, params });
            } else if name.eq_ignore_ascii_case("content-type") {
                form = value.trim().to_ascii_lowercase().starts_with("application/x-www-form-urlencoded");
            }
        }
        if form && let Some(b) = body_start {
            let region = b..b + text[b..].trim_end_matches(['\r', '\n']).len();
            let params = split(text, region.clone(), Kind::Form);
            p.groups.push(Group { kind: Kind::Form, whole: region.clone(), region, params });
        }
        p
    }

    /// `METHOD target HTTP/1.1` の target から Query を取り出す。
    fn request_line(&mut self, start: usize, line: &str) {
        let Some(sp) = line.find(' ') else { return };
        let t_start = sp + 1;
        let t_end = line[t_start..].find(' ').map_or(line.len(), |e| t_start + e);
        let target = &line[t_start..t_end];
        let Some(q) = target.find('?') else {
            self.path_end = Some(start + target.find('#').map_or(t_end, |h| t_start + h));
            return;
        };
        let q = t_start + q;
        let end = line[q..t_end].find('#').map_or(t_end, |h| q + h);
        let region = start + q + 1..start + end;
        let params = split(line, q + 1..end, Kind::Query).into_iter().map(|p| shift(p, start)).collect();
        // Query は先頭に置く（表の並びと合わせる）
        self.groups.insert(0, Group { kind: Kind::Query, region, whole: start + q..start + end, params });
    }

    /// その種類のパラメータを、表に出す順に通し番号付きで並べる。
    pub fn of(&self, kind: Kind) -> impl Iterator<Item = (&Group, &Param)> {
        self.groups.iter().filter(move |g| g.kind == kind).flat_map(|g| g.params.iter().map(move |p| (g, p)))
    }

    /// その種類の `n` 番目のパラメータがあるグループと、グループの中での位置。
    pub fn nth(&self, kind: Kind, n: usize) -> Option<(&Group, usize)> {
        self.groups.iter().filter(|g| g.kind == kind).flat_map(|g| (0..g.params.len()).map(move |i| (g, i))).nth(n)
    }

    /// その種類のパラメータを足せるか（form の Body は Content-Type が form のときだけ）。
    pub fn can_add(&self, kind: Kind) -> bool {
        match kind {
            Kind::Query => self.path_end.is_some() || self.groups.iter().any(|g| g.kind == Kind::Query),
            Kind::Cookie => true,
            Kind::Form => self.groups.iter().any(|g| g.kind == Kind::Form),
        }
    }
}

/// ヘッダ行の `:` までの長さ。
fn name_len(line: &str) -> usize {
    line.find(':').unwrap_or(line.len())
}

fn shift(p: Param, by: usize) -> Param {
    Param {
        span: p.span.start + by..p.span.end + by,
        name: p.name.start + by..p.name.end + by,
        value: p.value.map(|v| v.start + by..v.end + by),
    }
}

/// `region` を区切り文字で分ける。空の区切りは飛ばす。Cookie は区切りの前後の空白を除く。
fn split(text: &str, region: Range<usize>, kind: Kind) -> Vec<Param> {
    let mut out = Vec::new();
    let mut seg_start = region.start;
    let bytes = text.as_bytes();
    for i in region.start..=region.end {
        if i < region.end && bytes[i] != kind.sep() {
            continue;
        }
        let (mut s, mut e) = (seg_start, i);
        seg_start = i + 1;
        if kind == Kind::Cookie {
            while s < e && matches!(bytes[s], b' ' | b'\t') {
                s += 1;
            }
            while e > s && matches!(bytes[e - 1], b' ' | b'\t') {
                e -= 1;
            }
        }
        if s == e {
            continue;
        }
        let param = match text[s..e].find('=') {
            Some(eq) => Param { span: s..e, name: s..s + eq, value: Some(s + eq + 1..e) },
            None => Param { span: s..e, name: s..e, value: None },
        };
        out.push(param);
    }
    out
}

/// 表に出す文字列と、それが生の値か（デコードしていないか）。
/// Cookie には決まったエンコードが無い（Base64 の `+` も多い）ので常に生の値で見せる。
/// 不正な `%` や UTF-8 にならないものは、崩さないよう生の値で見せる。
pub fn display(kind: Kind, raw: &str, enc: Encoding) -> (String, bool) {
    if kind == Kind::Cookie || enc == Encoding::Raw {
        return (raw.to_owned(), true);
    }
    match strict_decode(raw) {
        Some(s) => (s, false),
        None => (raw.to_owned(), true),
    }
}

fn strict_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let valid = b.iter().enumerate().all(|(i, &c)| c != b'%' || b.get(i + 1..i + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)));
    if !valid {
        return None;
    }
    String::from_utf8(text_codec::url_decode(s.as_bytes())).ok()
}

/// 表で入力した文字列を、テキストに書き込む形にする。`raw` は表に生の値で出していたか。
pub fn encode(kind: Kind, field: Field, s: &str, enc: Encoding, raw: bool) -> String {
    let name = field == Field::Name;
    match kind {
        _ if enc == Encoding::Raw => s.to_owned(),
        // 区切りと改行だけ。それ以外の文字はそのまま（% も触らないので二重エンコードにならない）
        Kind::Cookie => escape(s, |c| matches!(c, b';' | b'\r' | b'\n') || name && c == b'='),
        // デコードできずに生の値で見せていたものは、見たとおりに書く
        _ if raw => s.to_owned(),
        _ if enc == Encoding::All => text_codec::url_encode(s.as_bytes(), false),
        _ => escape(s, |c| matches!(c, b'%' | b'&' | b'#' | b'+' | b' ') || !(0x20..0x7f).contains(&c) || name && c == b'='),
    }
}

fn escape(s: &str, needs: impl Fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        let bytes = &s.as_bytes()[i..i + c.len_utf8()];
        if bytes.iter().any(|&b| needs(b)) {
            for b in bytes {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// パラメータの名前か値を `new`（書き込む形）に置き換える。`=` が無いパラメータの値なら `=` を足す。
pub fn set(text: &mut String, p: &Param, field: Field, new: &str) {
    match (field, &p.value) {
        (Field::Name, _) => text.replace_range(p.name.clone(), new),
        (Field::Value, Some(v)) => text.replace_range(v.clone(), new),
        (Field::Value, None) => text.insert_str(p.name.end, &format!("={new}")),
    }
}

/// `group` の `i` 番目のパラメータを区切りごと消す。最後の 1 つなら `?` や Cookie ヘッダ行も消す。
pub fn remove(text: &mut String, g: &Group, i: usize) {
    let ps = &g.params;
    let r = if ps.len() <= 1 {
        g.whole.clone()
    } else if i + 1 < ps.len() {
        ps[i].span.start..ps[i + 1].span.start
    } else {
        ps[i - 1].span.end..ps[i].span.end
    };
    text.replace_range(r, "");
}

/// 空のパラメータ（`=`）を末尾に足す。足せなければ false。
pub fn add(text: &mut String, kind: Kind) -> bool {
    let p = Params::parse(text);
    let last = p.groups.iter().rfind(|g| g.kind == kind);
    match (kind, last) {
        (_, Some(g)) => {
            let ends_with_sep = text[g.region.clone()].trim_end().ends_with(kind.sep() as char);
            let ins = match kind {
                _ if g.params.is_empty() || ends_with_sep => "=",
                Kind::Cookie => "; =",
                _ => "&=",
            };
            text.insert_str(g.region.end, ins);
        }
        (Kind::Query, None) => match p.path_end {
            Some(at) => text.insert_str(at, "?="),
            None => return false,
        },
        (Kind::Cookie, None) => {
            let lead = if text[..p.head_end].ends_with('\n') { "" } else { p.eol };
            text.insert_str(p.head_end, &format!("{lead}Cookie: ={}", p.eol));
        }
        (Kind::Form, None) => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str, kind: Kind) -> Vec<(String, Option<String>)> {
        Params::parse(text)
            .of(kind)
            .map(|(_, p)| (p.raw(text, Field::Name).to_owned(), p.value.as_ref().map(|v| text[v.clone()].to_owned())))
            .collect()
    }

    fn pairs(v: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        v.iter().map(|(n, v)| (n.to_string(), v.map(str::to_string))).collect()
    }

    const REQ: &str = "POST /p/a?q=a%20b&&flag&x=1+2#frag HTTP/1.1\nHost: h\nCookie: s=QUJD+/=; theme=dark\ncookie:a=1;b\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\n\nuser=%E7%AE%A1&pw=p%26w\n";

    #[test]
    fn parses_query_cookie_and_form() {
        assert_eq!(names(REQ, Kind::Query), pairs(&[("q", Some("a%20b")), ("flag", None), ("x", Some("1+2"))]));
        assert_eq!(names(REQ, Kind::Cookie), pairs(&[("s", Some("QUJD+/=")), ("theme", Some("dark")), ("a", Some("1")), ("b", None)]));
        assert_eq!(names(REQ, Kind::Form), pairs(&[("user", Some("%E7%AE%A1")), ("pw", Some("p%26w"))]));
        // Content-Type が form でなければ Body は読まない
        assert_eq!(names("POST / HTTP/1.1\nContent-Type: application/json\n\na=1", Kind::Form), []);
        assert!(!Params::parse("POST / HTTP/1.1\n\na=1").can_add(Kind::Form));
    }

    #[test]
    fn display_decodes_only_what_round_trips() {
        assert_eq!(display(Kind::Query, "a%20b+c", Encoding::Minimal), ("a b c".into(), false));
        assert_eq!(display(Kind::Form, "%E7%AE%A1", Encoding::Minimal), ("管".into(), false));
        assert_eq!(display(Kind::Query, "a%20b", Encoding::Raw), ("a%20b".into(), true));
        // 不正な % や UTF-8 にならないものは生のまま
        assert_eq!(display(Kind::Query, "100%", Encoding::Minimal), ("100%".into(), true));
        assert_eq!(display(Kind::Query, "%FF", Encoding::Minimal), ("%FF".into(), true));
        // Cookie はデコードしない（Base64 の + を空白にしない）
        assert_eq!(display(Kind::Cookie, "QUJD+/%3D", Encoding::Minimal), ("QUJD+/%3D".into(), true));
    }

    #[test]
    fn encode_keeps_payload_readable() {
        let e = |s| encode(Kind::Query, Field::Value, s, Encoding::Minimal, false);
        assert_eq!(e("' OR 1=1 --<x>"), "'%20OR%201=1%20--<x>");
        assert_eq!(e("a&b#c+d%"), "a%26b%23c%2Bd%25");
        assert_eq!(e("管"), "%E7%AE%A1");
        assert_eq!(encode(Kind::Query, Field::Name, "a=b", Encoding::Minimal, false), "a%3Db");
        assert_eq!(encode(Kind::Form, Field::Value, "a'b", Encoding::All, false), "a%27b");
        assert_eq!(encode(Kind::Query, Field::Value, "a b", Encoding::Raw, false), "a b");
        // 生の値で見せていたものはエンコードしない（二重エンコードにしない）
        assert_eq!(encode(Kind::Query, Field::Value, "%FF%", Encoding::Minimal, true), "%FF%");
        assert_eq!(encode(Kind::Cookie, Field::Value, "x;y %41", Encoding::All, true), "x%3By %41");
    }

    #[test]
    fn set_touches_only_that_value() {
        let mut t = REQ.to_owned();
        let p = Params::parse(&t);
        let (_, x) = p.of(Kind::Query).nth(2).unwrap();
        set(&mut t, x, Field::Value, "9");
        assert_eq!(t, REQ.replace("x=1+2", "x=9"));
        let p = Params::parse(&t);
        let (_, flag) = p.of(Kind::Query).nth(1).unwrap();
        set(&mut t, flag, Field::Value, "on");
        assert!(t.starts_with("POST /p/a?q=a%20b&&flag=on&x=9#frag HTTP/1.1\n"), "{t}");
        let p = Params::parse(&t);
        let (_, theme) = p.of(Kind::Cookie).nth(1).unwrap();
        set(&mut t, theme, Field::Name, "mode");
        assert!(t.contains("Cookie: s=QUJD+/=; mode=dark\n"), "{t}");
    }

    #[test]
    fn remove_takes_separator_and_empty_group() {
        let remove_nth = |t: &mut String, kind, n| {
            let p = Params::parse(t);
            let g = p.groups.iter().filter(|g| g.kind == kind).find(|g| g.params.len() > n).unwrap().clone();
            remove(t, &g, n);
        };
        let mut t = REQ.to_owned();
        remove_nth(&mut t, Kind::Query, 0);
        assert!(t.starts_with("POST /p/a?flag&x=1+2#frag "), "{t}");
        remove_nth(&mut t, Kind::Query, 1);
        assert!(t.starts_with("POST /p/a?flag#frag "), "{t}");
        remove_nth(&mut t, Kind::Query, 0);
        assert!(t.starts_with("POST /p/a#frag "), "{t}");
        remove_nth(&mut t, Kind::Cookie, 1);
        assert!(t.contains("\nCookie: s=QUJD+/=\ncookie:a=1;b\n"), "{t}");
        // 最後の 1 つを消すとヘッダ行ごと消える
        remove_nth(&mut t, Kind::Cookie, 0);
        assert!(t.contains("Host: h\ncookie:a=1;b\nContent-Type"), "{t}");
        remove_nth(&mut t, Kind::Form, 1);
        assert!(t.ends_with("\n\nuser=%E7%AE%A1\n"), "{t}");
    }

    #[test]
    fn add_appends_empty_param() {
        let mut t = "GET /a#f HTTP/1.1\r\nHost: h\r\n\r\n".to_owned();
        assert!(add(&mut t, Kind::Query));
        assert_eq!(t, "GET /a?=#f HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(add(&mut t, Kind::Query));
        assert_eq!(t, "GET /a?=&=#f HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(add(&mut t, Kind::Cookie));
        assert_eq!(t, "GET /a?=&=#f HTTP/1.1\r\nHost: h\r\nCookie: =\r\n\r\n");
        assert!(add(&mut t, Kind::Cookie));
        assert!(t.contains("Cookie: =; =\r\n"), "{t}");
        assert!(!add(&mut t, Kind::Form), "form でなければ足さない");
        let mut t = "POST / HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\n".to_owned();
        assert!(add(&mut t, Kind::Form));
        assert!(add(&mut t, Kind::Form));
        assert!(t.ends_with("\n\n=&="), "{t}");
        // 末尾が区切りなら区切りを重ねない
        let mut t = "GET /?a=1& HTTP/1.1\n\n".to_owned();
        add(&mut t, Kind::Query);
        assert!(t.starts_with("GET /?a=1&= "), "{t}");
    }
}
