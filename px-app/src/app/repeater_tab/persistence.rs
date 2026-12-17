//! 再送信のタブと履歴の保存・復元。レスポンス本文は案件の通信記録を参照する。

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{PxApp, RepeaterState, RepeaterTab, SentRequest};
use crate::text_codec;

/// 編集中の内容を保存しに行く間隔
const SAVE_INTERVAL: Duration = Duration::from_secs(2);

/// 案件フォルダの repeater.json。レスポンスは History に記録してあるので、その ID だけを持つ。
#[derive(Serialize, Deserialize, Default)]
struct SavedRepeater {
    #[serde(default)]
    selected: u64,
    #[serde(default)]
    tabs: Vec<SavedTab>,
}

#[derive(Serialize, Deserialize)]
struct SavedTab {
    id: u64,
    title: String,
    origin: String,
    text: String,
    /// UTF-8 でない Body（Base64）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binary_body: Option<String>,
    #[serde(default = "yes")]
    fix_content_length: bool,
    #[serde(default)]
    cursor: usize,
    #[serde(default)]
    history: Vec<SavedSent>,
}

#[derive(Serialize, Deserialize)]
struct SavedSent {
    origin: String,
    text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binary_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flow_id: Option<i64>,
}

fn yes() -> bool {
    true
}

fn encode_body(b: &Option<Vec<u8>>) -> Option<String> {
    b.as_ref().map(|b| text_codec::base64_encode(b, false))
}

fn decode_body(s: Option<String>) -> Option<Vec<u8>> {
    s.map(|s| if s.is_empty() { Vec::new() } else { text_codec::base64_decode(&s).unwrap_or_default() })
}

impl RepeaterState {
    fn to_saved(&self) -> SavedRepeater {
        let tabs = self
            .tabs
            .iter()
            .map(|t| SavedTab {
                id: t.id,
                title: t.title.clone(),
                origin: t.origin.clone(),
                text: t.text.clone(),
                binary_body: encode_body(&t.binary_body),
                fix_content_length: t.fix_content_length,
                cursor: t.cursor,
                history: t
                    .history
                    .iter()
                    .map(|s| SavedSent {
                        origin: s.origin.clone(),
                        text: s.text.clone(),
                        binary_body: encode_body(&s.binary_body),
                        flow_id: s.flow_id,
                    })
                    .collect(),
            })
            .collect();
        SavedRepeater { selected: self.selected, tabs }
    }

    fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.to_saved()).unwrap_or_default()
    }

    /// 保存したタブで置き換える。レスポンスは表示するときに History から読む。
    fn restore(&mut self, saved: SavedRepeater) {
        self.tabs = saved
            .tabs
            .into_iter()
            .map(|t| {
                let history: Vec<SentRequest> = t
                    .history
                    .into_iter()
                    .map(|s| SentRequest {
                        origin: s.origin,
                        text: s.text,
                        binary_body: decode_body(s.binary_body),
                        response: None,
                        flow_id: s.flow_id,
                    })
                    .collect();
                RepeaterTab {
                    id: t.id,
                    title: t.title,
                    origin: t.origin,
                    text: t.text,
                    binary_body: decode_body(t.binary_body),
                    fix_content_length: t.fix_content_length,
                    pending: None,
                    cursor: t.cursor.min(history.len().saturating_sub(1)),
                    history,
                    error: None,
                    sent: 0,
                }
            })
            .collect();
        self.next_id = self.tabs.iter().map(|t| t.id).max().unwrap_or(0) + 1;
        self.selected = if self.tabs.iter().any(|t| t.id == saved.selected) {
            saved.selected
        } else {
            self.tabs.first().map_or(0, |t| t.id)
        };
    }
}

impl PxApp {
    /// 開いた案件の repeater.json からタブを戻す。
    pub(in crate::app) fn load_repeater(&mut self) {
        let Some(project) = &self.project else { return };
        match std::fs::read_to_string(project.repeater_path()) {
            Ok(text) => match serde_json::from_str::<SavedRepeater>(&text) {
                Ok(saved) => self.repeater.restore(saved),
                Err(e) => self.status_message = format!("repeater.json を読めませんでした（再送信のタブは空で始めます）: {e}"),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.status_message = format!("repeater.json を読めませんでした: {e}"),
        }
        // 開いた直後の内容は書き直さない
        self.repeater.saved = Some(self.repeater.to_json());
    }

    /// タブの内容が変わっていれば案件フォルダに保存する。`force` でなければ一定の間隔でだけ調べる。
    pub(in crate::app) fn save_repeater(&mut self, force: bool) {
        let Some(project) = &self.project else { return };
        let repeater = &mut self.repeater;
        if !force && repeater.save_checked.is_some_and(|t| t.elapsed() < SAVE_INTERVAL) {
            return;
        }
        repeater.save_checked = Some(Instant::now());
        let json = repeater.to_json();
        if repeater.saved.as_deref() == Some(json.as_str()) {
            return;
        }
        let path = project.repeater_path();
        // 一時ファイルに書いてから置き換え、途中で落ちても壊れたファイルを残さない
        let tmp = path.with_extension("json.tmp");
        match std::fs::write(&tmp, &json).and_then(|()| std::fs::rename(&tmp, &path)) {
            Ok(()) => repeater.saved = Some(json),
            Err(e) => self.status_message = format!("再送信のタブを保存できませんでした: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_tabs_round_trip() {
        let mut r = RepeaterState::default();
        r.add("https://a.example".into(), "GET / HTTP/1.1\n\n".into(), None, "A".into());
        r.add("http://b.example:8080".into(), "POST /u HTTP/1.1\n\n".into(), Some(vec![0, 0xff]), "B".into());
        let tab = &mut r.tabs[1];
        tab.fix_content_length = false;
        for (i, id) in [Some(7), None].into_iter().enumerate() {
            tab.history.push(SentRequest {
                origin: tab.origin.clone(),
                text: format!("v{i}"),
                binary_body: None,
                response: None,
                flow_id: id,
            });
        }
        tab.cursor = 1;
        r.selected = 1;

        let json = r.to_json();
        let mut back = RepeaterState::default();
        back.restore(serde_json::from_str(&json).unwrap());
        assert_eq!(back.to_json(), json, "保存した内容がそのまま戻る");
        assert_eq!(back.selected, 1);
        assert_eq!(back.next_id, 3, "続けて開くタブの番号は重ならない");
        let b = &back.tabs[1];
        assert_eq!(
            (b.title.as_str(), b.binary_body.as_deref(), b.fix_content_length),
            ("#2 B", Some(&[0u8, 0xff][..]), false)
        );
        assert_eq!(b.history.iter().map(|s| s.flow_id).collect::<Vec<_>>(), [Some(7), None]);
        assert!(b.history.iter().all(|s| s.response.is_none()), "レスポンスは表示するときにログから読む");

        // 選んでいたタブが無い・壊れた位置でも開ける
        let mut odd = RepeaterState::default();
        odd.restore(
            serde_json::from_str(
                r#"{"selected": 9, "tabs": [{"id": 4, "title": "t", "origin": "o", "text": "x", "cursor": 5}]}"#,
            )
            .unwrap(),
        );
        assert_eq!((odd.selected, odd.tabs[0].cursor, odd.tabs[0].fix_content_length), (4, 0, true));
    }
}
