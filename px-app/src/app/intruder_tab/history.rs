//! 結果だけを案件内に退避する。履歴を開いても現在の設定や保存対象は変えない。
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use super::{AttackResult, IntruderState, SavedIntruder};

#[derive(Default)]
pub(super) struct History {
    names: Vec<String>,
    selected: Option<String>,
    pub(super) view: Option<SavedIntruder>,
}

impl History {
    pub(super) fn refresh(&mut self, dir: &Path) -> io::Result<()> {
        if !dir.try_exists()? { return Ok(()); }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() && entry.path().extension().is_some_and(|ext| ext == "json")
                && let Ok(name) = entry.file_name().into_string() {
                names.push(name);
            }
        }
        names.sort_unstable_by(|a,b| b.cmp(a));
        self.names = names;
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct Snapshot<'a> {
    baseline: &'a Option<AttackResult>,
    results: &'a [AttackResult],
    total: usize,
    interrupted: bool,
    recovered: bool,
}

fn save_snapshot(dir: &Path, data: &SavedIntruder) -> io::Result<String> {
    let snapshot = Snapshot {
        baseline: &data.baseline,
        results: &data.results,
        total: data.total,
        interrupted: data.interrupted,
        recovered: data.recovered,
    };
    let bytes = serde_json::to_vec(&snapshot)?;
    fs::create_dir_all(dir)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000;
    let stamp = crate::display_format::format_datetime(now as i64).replace(['-', ':'], "").replace(' ', "-");
    let first = data.results.first().and_then(|r| r.flow_id).unwrap_or_default();
    let label = format!("{stamp}-{}件-#{first}", data.results.len());
    // 完了したファイルだけを一覧に含める。ファイル名の衝突で既存の履歴を上書きしない。
    for n in 0..1000 {
        let name = format!("{label}-{n:03}.json");
        let path = dir.join(&name);
        if path.try_exists()? { continue; }
        let tmp = path.with_extension("tmp");
        let mut file = match fs::File::create_new(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = file.write_all(&bytes).and_then(|_| file.sync_all());
        drop(file);
        if let Err(e) = result.and_then(|_| fs::rename(&tmp, &path)) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(name);
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "履歴のファイル名が重複しています"))
}

impl IntruderState {
    fn change_view(&mut self, name: Option<String>, view: Option<SavedIntruder>) {
        self.history.selected = name;
        self.history.view = view;
        self.selected_number = None;
        self.selected_flow = None;
        self.filter.clear();
        self.errors_only = false;
        self.review_only = false;
        self.order.clear();
        self.order_dirty = true;
    }

    pub(super) fn preserve_results(&mut self, dir: &Path) -> io::Result<()> {
        if !self.data.results.is_empty() || self.data.baseline.is_some() {
            let name = save_snapshot(dir, &self.data)?;
            self.history.names.insert(0, name);
        }
        self.change_view(None, None);
        Ok(())
    }

    pub(super) fn history_controls(&mut self, ui: &mut egui::Ui, dir: &Path) {
        let mut selected = self.history.selected.clone();
        ui.horizontal_wrapped(|ui| {
            ui.label("実行履歴");
            ui.add_enabled_ui(!self.running(), |ui| {
                egui::ComboBox::from_id_salt("intruder_history")
                    .selected_text(selected.as_deref().unwrap_or("現在の結果").trim_end_matches(".json"))
                    .width(310.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut selected, None, "現在の結果");
                        for name in &self.history.names {
                            if ui.selectable_label(selected.as_ref() == Some(name), name.trim_end_matches(".json")).clicked() {
                                selected = Some(name.clone());
                            }
                        }
                    });
                if selected.is_some() && ui.button("現在の結果に戻る").clicked() {
                    selected = None;
                }
            });
        });
        if selected != self.history.selected {
            if let Some(name) = selected {
                let result = fs::read(dir.join(&name)).and_then(|b| Ok(serde_json::from_slice::<SavedIntruder>(&b)?));
                match result {
                    Ok(data) => {
                        self.change_view(Some(name), Some(data));
                        self.error = None;
                    }
                    Err(e) => self.error = Some(format!("履歴を開けませんでした。{e}")),
                }
            } else {
                self.change_view(None, None);
            }
        }
        let displayed = self.history.view.as_ref().unwrap_or(&self.data);
        if displayed.recovered {
            ui.weak("ログから復元した結果です。番号は記録順です。元のペイロードと判定は含まれません。");
        } else if self.history.view.is_some() {
            let status = if displayed.interrupted { "中止" } else { "完了" };
            ui.label(format!("履歴を表示中　{status}  {} / {} 件", displayed.results.len(), displayed.total));
        }
    }
}

#[test]
fn history_preserves_previous_results_without_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = IntruderState::default();
    state.data.config.text = "private".into();
    state.data.results.push(AttackResult {
        number: 1, payloads: vec![], flow_id: Some(42), status: Some(200), duration_us: 10,
        response_len: 9, error: None, analysis: None,
    });
    state.data.total = 1;
    state.preserve_results(tmp.path()).unwrap();
    state.preserve_results(tmp.path()).unwrap();
    assert_ne!(state.history.names[0], state.history.names[1]);
    let file = tmp.path().join(&state.history.names[0]);
    let saved = fs::read_to_string(&file).unwrap();
    assert!(!saved.contains("private"));
    let restored: SavedIntruder = serde_json::from_str(&saved).unwrap();
    assert_eq!(restored.results[0].flow_id, Some(42));
    assert!(state.preserve_results(&file).is_err());
    assert_eq!(state.data.results[0].flow_id, Some(42));
    let mut history = History::default();
    history.refresh(tmp.path()).unwrap();
    assert_eq!(history.names, state.history.names);
}
