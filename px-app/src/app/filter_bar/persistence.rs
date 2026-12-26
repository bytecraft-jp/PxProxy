//! 絞り込み条件の保存・復元。案件フォルダの filter.json に置く（見ている人の表示の状態なので、zip には含めない）。

use std::time::{Duration, Instant};

use px_store::{ALL_COLORS, ALL_KINDS, ALL_METHODS, ALL_STATUS, ContentQuery, Filter, SearchIn};
use serde::{Deserialize, Serialize};

use super::FilterForm;
use crate::app::PxApp;

const SAVE_INTERVAL: Duration = Duration::from_secs(2);

/// 種類などは「隠すもの」を保存する。あとから種類が増えても、増えた分は表示される。
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct SavedFilter {
    text: String,
    text_regex: bool,
    hidden_kinds: u32,
    hidden_status: u32,
    hidden_methods: u32,
    hidden_colors: u32,
    noted_only: bool,
    in_scope_only: bool,
    content: String,
    content_regex: bool,
    case_sensitive: bool,
    /// `request` / `response`。それ以外は両方
    content_target: String,
    /// 入力欄の文字のまま（`1.5k` など）
    len_min: String,
    len_max: String,
    ms_min: String,
    ms_max: String,
    expanded: bool,
}

impl SavedFilter {
    fn new(f: &Filter, form: &FilterForm) -> Self {
        Self {
            text: f.text.clone(),
            text_regex: f.text_regex,
            hidden_kinds: ALL_KINDS & !f.kinds,
            hidden_status: ALL_STATUS & !f.status,
            hidden_methods: ALL_METHODS & !f.methods,
            hidden_colors: ALL_COLORS & !f.colors,
            noted_only: f.noted_only,
            in_scope_only: f.in_scope_only,
            content: f.content.text.clone(),
            content_regex: f.content.regex,
            case_sensitive: f.content.case_sensitive,
            content_target: match f.content.target {
                SearchIn::Both => "",
                SearchIn::Request => "request",
                SearchIn::Response => "response",
            }
            .into(),
            len_min: form.len_min.clone(),
            len_max: form.len_max.clone(),
            ms_min: form.ms_min.clone(),
            ms_max: form.ms_max.clone(),
            expanded: form.expanded,
        }
    }

    fn restore(self) -> (Filter, FilterForm) {
        let form = FilterForm { expanded: self.expanded, len_min: self.len_min, len_max: self.len_max, ms_min: self.ms_min, ms_max: self.ms_max, ..Default::default() };
        let mut filter = Filter {
            text: self.text,
            text_regex: self.text_regex,
            kinds: ALL_KINDS & !self.hidden_kinds,
            status: ALL_STATUS & !self.hidden_status,
            methods: ALL_METHODS & !self.hidden_methods,
            colors: ALL_COLORS & !self.hidden_colors,
            noted_only: self.noted_only,
            in_scope_only: self.in_scope_only,
            content: ContentQuery {
                text: self.content,
                regex: self.content_regex,
                case_sensitive: self.case_sensitive,
                target: match self.content_target.as_str() {
                    "request" => SearchIn::Request,
                    "response" => SearchIn::Response,
                    _ => SearchIn::Both,
                },
            },
            ..Default::default()
        };
        form.apply_amounts(&mut filter);
        (filter, form)
    }
}

/// 保存の状態。
#[derive(Default)]
pub(in crate::app) struct FilterSave {
    saved: SavedFilter,
    checked: Option<Instant>,
}

impl PxApp {
    /// 開いた案件の条件に戻す。保存したものが無ければ、条件なしで始める。
    pub(in crate::app) fn load_filter(&mut self) {
        let Some(project) = &self.project else { return };
        let saved = match std::fs::read_to_string(project.filter_path()) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                self.status_message = format!("filter.json を読めませんでした（絞り込みなしで始めます）: {e}");
                SavedFilter::default()
            }),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    self.status_message = format!("filter.json を読めませんでした（絞り込みなしで始めます）: {e}");
                }
                SavedFilter::default()
            }
        };
        let (filter, form) = saved.restore();
        self.history.filter_save = FilterSave { saved: SavedFilter::new(&filter, &form), checked: None };
        // 使えない条件（正規表現の誤り）のときに、前の案件の条件で表示しない
        self.history.applied = Filter::default();
        self.history.filter = filter;
        self.history.filter_form = form;
    }

    /// 条件が変わっていれば保存する。`force` でなければ一定の間隔でだけ調べる。
    pub(in crate::app) fn save_filter(&mut self, force: bool) {
        let Some(project) = &self.project else { return };
        let history = &mut self.history;
        let current = SavedFilter::new(&history.filter, &history.filter_form);
        let state = &mut history.filter_save;
        if current == state.saved {
            return;
        }
        if let Some(wait) = state.checked.and_then(|t| SAVE_INTERVAL.checked_sub(t.elapsed()))
            && !force
        {
            // 操作が止まって再描画されなくなっても、最後の変更を保存する
            self.egui_ctx.request_repaint_after(wait);
            return;
        }
        state.checked = Some(Instant::now());
        let path = project.filter_path();
        let tmp = path.with_extension("json.tmp");
        let result = serde_json::to_string_pretty(&current).map_err(std::io::Error::other).and_then(|json| std::fs::write(&tmp, json)).and_then(|()| std::fs::rename(&tmp, &path));
        match result {
            Ok(()) => state.saved = current,
            Err(e) => self.status_message = format!("絞り込みの条件を保存できませんでした: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_conditions_round_trip() {
        let form = FilterForm { expanded: true, len_min: "1.5k".into(), ms_max: "200".into(), ..Default::default() };
        let mut filter = Filter { text: "api".into(), kinds: 0b101, status: 0b10, methods: 1, colors: 2, noted_only: true, in_scope_only: true, ..Default::default() };
        filter.content = ContentQuery { text: "a(".into(), regex: true, case_sensitive: true, target: SearchIn::Response };
        form.apply_amounts(&mut filter);
        let json = serde_json::to_string(&SavedFilter::new(&filter, &form)).unwrap();
        let (back, back_form) = serde_json::from_str::<SavedFilter>(&json).unwrap().restore();
        assert_eq!(back, filter);
        assert_eq!(back.length.0, Some(1536));
        assert!(back_form.expanded && back_form.len_min == "1.5k");
        assert!(serde_json::from_str::<SavedFilter>("{}").unwrap().restore().0.is_default());
    }
}
