//! 連続送信の応答の自動判定。ペイロードの反射とエスケープの有無、指定した文字列との一致、
//! パッシブチェックの検出、元のリクエストの応答（基準）との差を調べる。通信はしない。

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;

use px_store::codec::{hex_digit_value, url_decode};
use px_store::passive::{self, Exchange};
use px_store::{NewFlow, decode_content, header_value, truncate_str};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// これより短いペイロードは偶然一致しやすいので、反射を調べない
const MIN_REFLECTED_CHARS: usize = 3;
/// 1 つの応答で調べる反射の数の上限
const MAX_REFLECTIONS: usize = 1000;
/// 基準との一致率（%）がこれより低ければ要確認にする
const SIMILARITY_THRESHOLD: u8 = 90;
/// 抜き出す値の数と長さの上限
const MAX_EXTRACTED: usize = 20;
const MAX_EXTRACTED_LEN: usize = 200;

/// 応答から探すもの。1 行に 1 つ。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseRules {
    /// 応答（ヘッダと Body）に含まれるかを調べる文字列
    pub patterns: String,
    /// `patterns` を正規表現として扱う（false なら大文字小文字を無視した文字列）
    pub regex: bool,
    /// 値を抜き出す正規表現。`()` があれば最初のグループ、無ければ全体
    pub extract: String,
}

impl ResponseRules {
    pub fn compile(&self) -> Result<ResponseAnalyzer, String> {
        let patterns = self
            .patterns
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let re = if self.regex { Regex::new(line) } else { RegexBuilder::new(&regex::escape(line)).case_insensitive(true).build() };
                re.map(|re| (line.to_string(), re)).map_err(|e| format!("一致条件の正規表現が不正です: {e}"))
            })
            .collect::<Result<_, _>>()?;
        let extract = match self.extract.trim() {
            "" => None,
            s => Some(Regex::new(s).map_err(|e| format!("抜き出しの正規表現が不正です: {e}"))?),
        };
        Ok(ResponseAnalyzer { patterns, extract })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResponseAnalyzer {
    patterns: Vec<(String, Regex)>,
    extract: Option<Regex>,
}

/// ペイロードが応答に現れた。記号を含まないペイロードなら、どちらも空。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reflection {
    /// エスケープされずに現れた記号
    pub raw: String,
    /// すべての箇所でエスケープされていた記号
    pub escaped: String,
}

/// 基準の応答との差。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseDifference {
    pub status_changed: bool,
    pub length_delta: i64,
    /// 本文の一致率（%）。反射したペイロードと、毎回変わる部分は除く
    pub similarity: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseAnalysis {
    pub reflection: Option<Reflection>,
    /// 一致した条件
    pub matches: Vec<String>,
    /// 抜き出した値
    pub extracted: Vec<String>,
    /// パッシブチェックの検出の名前。基準があれば、基準に無かったものだけ
    pub findings: Vec<String>,
    pub difference: Option<ResponseDifference>,
    pub needs_review: bool,
}

/// 元のリクエストの応答。
pub struct Baseline {
    status: Option<u16>,
    len: usize,
    body: String,
    tokens: Tokens,
    /// 同じリクエストを 2 回送ったときに変わった語の数
    volatile: usize,
    checks: HashSet<&'static str>,
    matches: HashSet<String>,
    /// 置き換える前の値の語（ペイロードに変われば消えるので、差に数えない）
    original_values: HashSet<u64>,
}

impl ResponseAnalyzer {
    /// `samples` は元のリクエストを送った結果。2 つあれば、毎回変わる部分の量を見積もる。
    pub fn baseline(&self, samples: &[NewFlow], original_values: &[String]) -> Option<Baseline> {
        let usable: Vec<&NewFlow> = samples.iter().filter(|f| f.error.is_none() && f.status.is_some()).collect();
        let first = *usable.first()?;
        let body = decoded_body(first);
        let tokens = count_tokens(&body);
        let volatile = usable.get(1).map_or(0, |f| different_tokens(&tokens, &count_tokens(&decoded_body(f)), [&HashSet::new(); 2]));
        Some(Baseline {
            status: first.status,
            len: first.res_body.len(),
            checks: scan(first).into_iter().map(|h| h.check.id).collect(),
            matches: self.matches(&full_text(first, &body)).into_iter().collect(),
            original_values: original_values.iter().flat_map(|v| count_tokens(v).into_keys()).collect(),
            body,
            tokens,
            volatile,
        })
    }

    pub fn analyze<'a>(&self, flow: &NewFlow, payloads: impl IntoIterator<Item = &'a str>, baseline: Option<&Baseline>) -> ResponseAnalysis {
        if flow.status.is_none() {
            return ResponseAnalysis::default();
        }
        let body = decoded_body(flow);
        let text = full_text(flow, &body);
        // 基準にも現れる文字列は、反射したのか元からあるのか区別できない
        let in_baseline = |p: &str| baseline.is_some_and(|b| b.body.contains(p));
        let mut found: Option<Reflection> = None;
        let mut ranges = Vec::new();
        // 短くて反射を調べないペイロードも、応答に現れただけで差に数えない
        let mut inserted = HashSet::new();
        for payload in payloads {
            inserted.extend(count_tokens(payload).into_keys());
            let decoded = String::from_utf8(url_decode(payload.as_bytes())).ok().filter(|d| d != payload);
            for p in decoded.iter().map(String::as_str).chain([payload]) {
                if p.trim().chars().count() < MIN_REFLECTED_CHARS || in_baseline(p) {
                    continue;
                }
                if let Some((r, at)) = find_reflection(&body, p) {
                    found.get_or_insert_default().merge(r);
                    ranges.extend(at);
                    break;
                }
            }
        }
        let matches = self.matches(&text);
        let findings: Vec<String> = {
            let mut seen = HashSet::new();
            scan(flow)
                .into_iter()
                // 反射は、記号の扱いまで分かる `reflection` のほうに出す
                .filter(|h| h.check.id != "reflected-input" && baseline.is_none_or(|b| !b.checks.contains(h.check.id)) && seen.insert(h.check.id))
                .map(|h| h.check.title.to_string())
                .collect()
        };
        let difference = baseline.map(|b| {
            let tokens = count_tokens(&without_ranges(&body, ranges));
            let total: usize = tokens.values().sum::<usize>() + b.tokens.values().sum::<usize>();
            let different = different_tokens(&b.tokens, &tokens, [&b.original_values, &inserted]).saturating_sub(b.volatile);
            ResponseDifference {
                status_changed: flow.status != b.status,
                length_delta: flow.res_body.len() as i64 - b.len as i64,
                similarity: (100 * total.saturating_sub(different)).checked_div(total).map_or(100, |v| v as u8),
            }
        });
        let needs_review = found.as_ref().is_some_and(|r| !r.raw.is_empty())
            || matches.iter().any(|m| baseline.is_none_or(|b| !b.matches.contains(m)))
            || baseline.is_some() && !findings.is_empty()
            || difference.as_ref().is_some_and(|d| d.status_changed || d.similarity < SIMILARITY_THRESHOLD);
        ResponseAnalysis { reflection: found, matches, extracted: self.extracted(&text), findings, difference, needs_review }
    }

    fn matches(&self, text: &str) -> Vec<String> {
        self.patterns.iter().filter(|(_, re)| re.is_match(text)).map(|(name, _)| name.clone()).collect()
    }

    fn extracted(&self, text: &str) -> Vec<String> {
        let Some(re) = &self.extract else { return Vec::new() };
        re.captures_iter(text)
            .filter_map(|c| c.get(1).or_else(|| c.get(0)))
            .map(|m| truncate_str(m.as_str(), MAX_EXTRACTED_LEN).to_string())
            .take(MAX_EXTRACTED)
            .collect()
    }
}

/// Content-Encoding を外した Body。外せなければ受信したまま。
pub(crate) fn decoded_body(flow: &NewFlow) -> String {
    let head = String::from_utf8_lossy(flow.res_head.as_deref().unwrap_or_default());
    let decoded = header_value(&head, "content-encoding").and_then(|e| decode_content(e, &flow.res_body).ok().flatten());
    String::from_utf8_lossy(decoded.as_deref().unwrap_or(&flow.res_body)).into_owned()
}

pub(crate) fn full_text(flow: &NewFlow, body: &str) -> String {
    format!("{}{body}", String::from_utf8_lossy(flow.res_head.as_deref().unwrap_or_default()))
}

fn scan(f: &NewFlow) -> Vec<passive::Hit> {
    passive::scan(&Exchange {
        scheme: &f.scheme,
        host: &f.host,
        method: &f.method,
        target: &f.target,
        req_head: &f.req_head,
        req_body: &f.req_body,
        res_head: f.res_head.as_deref(),
        res_body: &f.res_body,
    })
}

// ---- 反射 -------------------------------------------------------------------

/// エスケープの有無を調べる記号
fn is_special(c: char) -> bool {
    matches!(c, '<' | '>' | '"' | '\'' | '&' | '`' | '\\')
}

impl Reflection {
    /// 1 か所でもそのまま出ていれば、そのまま出たとみなす。
    fn merge(&mut self, other: Self) {
        for c in other.raw.chars() {
            if !self.raw.contains(c) {
                self.raw.push(c);
            }
        }
        for c in other.escaped.chars() {
            if !self.escaped.contains(c) {
                self.escaped.push(c);
            }
        }
        let raw = &self.raw;
        self.escaped.retain(|c| !raw.contains(c));
    }
}

/// `payload` が現れる箇所を探す。文字ごとに、そのまま・HTML・JSON・URL のエスケープのどれでもよい。
pub(crate) fn find_reflection(body: &str, payload: &str) -> Option<(Reflection, Vec<Range<usize>>)> {
    let first = payload.chars().next()?;
    let mut result = Reflection::default();
    let mut ranges = Vec::new();
    let mut at = 0;
    while at < body.len() && ranges.len() < MAX_REFLECTIONS {
        let rest = &body[at..];
        let Some(c) = rest.chars().next() else { break };
        if (c == first || matches!(c, '&' | '\\' | '%'))
            && let Some((len, reflection)) = match_escaped(rest, payload)
        {
            result.merge(reflection);
            ranges.push(at..at + len);
            at += len;
        } else if c == '\\' && first != '\\' {
            // `\"` の `"` だけを見て、エスケープされていないと誤らないように 2 文字進める
            at += 1 + rest[1..].chars().next().filter(|c| is_special(*c)).map_or(0, char::len_utf8);
        } else {
            at += c.len_utf8();
        }
    }
    (!ranges.is_empty()).then_some((result, ranges))
}

/// `text` の先頭が `payload` と一致すれば、一致した長さと記号の扱いを返す。
fn match_escaped(text: &str, payload: &str) -> Option<(usize, Reflection)> {
    let mut at = 0;
    let mut reflection = Reflection::default();
    for c in payload.chars() {
        let rest = &text[at..];
        let (len, escaped) = match escaped_len(rest, c) {
            Some(len) => (len, true),
            None if rest.starts_with(c) => (c.len_utf8(), false),
            None => return None,
        };
        at += len;
        if is_special(c) {
            reflection.merge(if escaped {
                Reflection { raw: String::new(), escaped: c.into() }
            } else {
                Reflection { raw: c.into(), escaped: String::new() }
            });
        }
    }
    Some((at, reflection))
}

/// `text` の先頭が `c` をエスケープしたものなら、その長さ。
fn escaped_len(text: &str, c: char) -> Option<usize> {
    if let Some(entity) = text.strip_prefix('&') {
        let end = entity.bytes().take(10).position(|b| b == b';')?;
        let name = &entity[..end];
        let value = match name.strip_prefix('#') {
            Some(n) => match n.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => n.parse().ok(),
            }
            .and_then(char::from_u32),
            None => match name {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "amp" => Some('&'),
                _ => None,
            },
        };
        return (value == Some(c)).then_some(end + 2);
    }
    if let Some(rest) = text.strip_prefix('\\') {
        if let Some(hex) = rest.strip_prefix('u').and_then(|r| r.get(..4))
            && u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) == Some(c)
        {
            return Some(6);
        }
        return (matches!(c, '"' | '\'' | '\\' | '/') && rest.starts_with(c)).then_some(2);
    }
    let mut buf = [0; 4];
    let expected = c.encode_utf8(&mut buf).as_bytes();
    let encoded = text.as_bytes().get(..expected.len() * 3)?;
    let same = encoded.chunks(3).zip(expected).all(|(e, b)| {
        e[0] == b'%' && matches!((hex_digit_value(e[1]), hex_digit_value(e[2])), (Some(h), Some(l)) if h << 4 | l == *b)
    });
    same.then_some(encoded.len())
}

// ---- 基準との差 -------------------------------------------------------------

type Tokens = HashMap<u64, usize>;

/// 英数字の並びごとの出現回数。長い数字や乱数らしい語は、毎回変わるものとして 1 種類にまとめる。
fn count_tokens(text: &str) -> Tokens {
    let mut tokens = Tokens::new();
    for word in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        let digits = word.bytes().filter(u8::is_ascii_digit).count();
        let random = digits == word.len() && digits >= 9 || word.is_ascii() && word.len() >= 16 && digits > 0;
        let mut hasher = DefaultHasher::new();
        if random { "\0" } else { word }.hash(&mut hasher);
        *tokens.entry(hasher.finish()).or_default() += 1;
    }
    tokens
}

/// 片方にしか無い語の数。`ignored` は、それぞれ a・b にだけ有っても数えない語。
fn different_tokens(a: &Tokens, b: &Tokens, ignored: [&HashSet<u64>; 2]) -> usize {
    let only = |x: &Tokens, y: &Tokens, ignored: &HashSet<u64>| -> usize {
        x.iter()
            .filter(|(t, _)| !ignored.contains(t))
            .map(|(t, n)| n.saturating_sub(y.get(t).copied().unwrap_or(0)))
            .sum()
    };
    only(a, b, ignored[0]) + only(b, a, ignored[1])
}

/// 2 つの本文の一致率（%）。
pub(crate) fn similarity(a: &str, b: &str) -> u8 {
    let (a, b) = (count_tokens(a), count_tokens(b));
    let total: usize = a.values().sum::<usize>() + b.values().sum::<usize>();
    (100 * total.saturating_sub(different_tokens(&a, &b, [&HashSet::new(); 2]))).checked_div(total).map_or(100, |v| v as u8)
}

fn without_ranges(text: &str, mut ranges: Vec<Range<usize>>) -> String {
    ranges.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for r in ranges {
        if r.start >= at {
            out.push_str(&text[at..r.start]);
            // 前後の語がつながって別の語にならないように区切る
            out.push(' ');
        }
        at = at.max(r.end);
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reflection(body: &str, payload: &str) -> Option<(String, String)> {
        find_reflection(body, payload).map(|(r, _)| (r.raw, r.escaped))
    }

    fn pair(raw: &str, escaped: &str) -> Option<(String, String)> {
        Some((raw.into(), escaped.into()))
    }

    #[test]
    fn reflection_tells_raw_and_escaped_characters_apart() {
        assert_eq!(reflection("<p>a\"<b>'</p>", "a\"<b>'"), pair("\"<>'", ""));
        assert_eq!(reflection("<p>a&quot;&lt;b&#62;&#x27;</p>", "a\"<b>'"), pair("", "\"<>'"));
        // 引用符だけエスケープし忘れている
        assert_eq!(reflection("value=\"x\"&lt;b&gt;\"", "x\"<b>"), pair("\"", "<>"));
        let json = r#"{"q":"@~u003cb~u003E~/"}"#.replace('@', "~\"").replace('~', "\\");
        assert_eq!(reflection(&json, "\"<b>/"), pair("", "\"<>"));
        assert_eq!(reflection("/?q=%3Cb%3e%E3%81%82", "<b>あ"), pair("", "<>"));
        assert_eq!(reflection("plain abc123", "abc123"), pair("", ""));
        assert_eq!(reflection("nothing", "<b>"), None);
        // 2 か所のうち片方だけそのまま
        assert_eq!(reflection("&lt;b&gt; <b>", "<b>"), pair("<>", ""));
        // 文字の境界と、途中で終わるエスケープ
        assert_eq!(reflection("あ&l;\\u00&#x;%3%", "<b>"), None);
        assert_eq!(reflection("\\", "\\u0"), None);
        assert_eq!(reflection("あ\\", "\"x"), None);
    }

    fn flow(status: u16, body: &str) -> NewFlow {
        let target = crate::server::Target { scheme: crate::server::Scheme::Http, host: "a.test".into(), port: 80 };
        let mut f = crate::server::new_flow(&target, 0, "GET", "/".into(), b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(), Vec::new());
        f.status = Some(status);
        f.res_head = Some(format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n").into_bytes());
        f.res_body = body.as_bytes().to_vec();
        f
    }

    #[test]
    fn only_meaningful_differences_need_review() {
        let analyzer = ResponseRules::default().compile().unwrap();
        let page = |name: &str, time: &str, token: &str| {
            format!("<html><body>Hello {name}. Time {time} <input name=csrf value={token}> one two three four five six seven eight nine ten</body></html>")
        };
        let samples = [flow(200, &page("old", "10:20:30", "a1b2c3d4e5f6a7b8c9")), flow(200, &page("old", "10:20:31", "ffb2c3d4e5f6a7b8c0"))];
        let base = analyzer.baseline(&samples, &["old".into()]).unwrap();
        let analyze = |f: &NewFlow, p: &str| analyzer.analyze(f, [p], Some(&base));

        let same = analyze(&flow(200, &page("newname", "10:20:32", "00b2c3d4e5f6a7b8c1")), "newname");
        assert_eq!(same.difference.as_ref().unwrap().similarity, 100, "{same:?}");
        assert!(!same.needs_review && same.reflection.is_some());

        let short = analyze(&flow(200, "x"), "x");
        assert_eq!(short.reflection, None, "短いペイロードは反射を調べない");
        let tiny = analyzer.baseline(&[flow(200, "old")], &["old".into()]).unwrap();
        assert!(!analyzer.analyze(&flow(200, "x"), ["x"], Some(&tiny)).needs_review, "埋め込まれただけなら差に数えない");

        let raw = analyze(&flow(200, &page("<u>x</u>", "10:20:32", "00b2c3d4e5f6a7b8c1")), "%3Cu%3Ex%3C/u%3E");
        assert_eq!(raw.reflection.as_ref().unwrap().raw, "<>", "URL エンコードしたペイロードが、戻して埋め込まれた");
        assert!(raw.needs_review);

        assert!(analyze(&flow(500, &page("abc", "10:20:32", "00b2c3d4e5f6a7b8c1")), "abc").needs_review, "ステータスが違う");
        let other = analyze(&flow(200, "<html>You have an error in your syntax</html>"), "abc");
        assert!(other.needs_review && other.difference.unwrap().similarity < 50);
        // 元の応答にもある文字列は反射とみなさない
        assert!(analyze(&flow(200, &page("x", "10:20:30", "a1b2c3d4e5f6a7b8c9")), "three").reflection.is_none());
    }

    #[test]
    fn patterns_extraction_and_errors() {
        let rules = ResponseRules { patterns: "SQL syntax\n\nnot there".into(), regex: false, extract: r"id=(\d+)".into() };
        let analyzer = rules.compile().unwrap();
        let f = flow(200, "sql SYNTAX id=12 id=345");
        let a = analyzer.analyze(&f, [], None);
        assert_eq!((a.matches, a.extracted), (vec!["SQL syntax".to_string()], vec!["12".to_string(), "345".to_string()]));
        assert!(a.needs_review);
        // 元の応答でも一致するなら、要確認にはしない
        let base = analyzer.baseline(std::slice::from_ref(&f), &[]).unwrap();
        assert!(!analyzer.analyze(&f, [], Some(&base)).needs_review);
        assert!(ResponseRules { patterns: "(".into(), regex: true, ..Default::default() }.compile().is_err());
        assert!(ResponseRules { patterns: "(".into(), ..Default::default() }.compile().is_ok());
        assert!(ResponseRules { extract: "(".into(), ..Default::default() }.compile().is_err());
        let mut failed = flow(200, "");
        failed.error = Some("x".into());
        assert!(analyzer.baseline(&[failed], &[]).is_none());
    }
}
