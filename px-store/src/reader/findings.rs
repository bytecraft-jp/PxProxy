//! パッシブチェックの検出一覧、集計、進捗。

use rusqlite::{Row, params};

use super::{Reader, SCOPE_FN};
use crate::{Finding, FindingGroup, Result, Severity, schema};

fn finding_from_row(r: &Row<'_>) -> rusqlite::Result<Finding> {
    Ok(Finding { flow_id: r.get(0)?, check: r.get(1)?, severity: Severity::from_i64(r.get(2)?), detail: r.get(3)? })
}

impl Reader {
    /// パッシブチェックの検出を、チェックとホストでまとめて返す（重い順）。
    pub fn finding_groups(&self, in_scope_only: bool) -> Result<Vec<FindingGroup>> {
        self.finding_groups_between(in_scope_only, 0, i64::MAX)
    }

    pub fn finding_counts_between(&self, after: i64, upto: i64) -> Result<Vec<(i64,usize)>> {
        let mut stmt = self.conn.prepare("SELECT flow_id, COUNT(*) FROM findings WHERE flow_id > ?1 AND flow_id <= ?2 GROUP BY flow_id")?;
        Ok(stmt.query_map(params![after, upto], |row| Ok((row.get(0)?, row.get::<_,u32>(1)? as usize)))?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn passive_upto(&self) -> Result<i64> {
        schema::meta_get(&self.conn, "passive_upto")
    }

    // 1 フローの検出は常に同じコミットに入るので、範囲別の DISTINCT 件数を加算できる。
    pub fn finding_groups_between(&self, in_scope_only: bool, after: i64, upto: i64) -> Result<Vec<FindingGroup>> {
        let scope = if in_scope_only { format!(" AND {SCOPE_FN}(f.host, f.target)") } else { String::new() };
        let sql = format!(
            "SELECT d.check_id, MAX(d.severity), f.host, COUNT(DISTINCT d.flow_id) FROM findings d
             JOIN flows f ON f.id = d.flow_id WHERE d.flow_id > ?1 AND d.flow_id <= ?2{scope}
             GROUP BY d.check_id, f.host ORDER BY MAX(d.severity) DESC, d.check_id, f.host"
        );
        let rows = self
            .conn
            .prepare_cached(&sql)?
            .query_map(params![after, upto], |r| {
                Ok(FindingGroup {
                    check: r.get(0)?,
                    severity: Severity::from_i64(r.get(1)?),
                    host: r.get(2)?,
                    flows: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// あるチェック・ホストの検出（フロー ID の昇順）。
    pub fn findings_in(&self, check: &str, host: &str) -> Result<Vec<Finding>> {
        self.findings_between(check, host, false, 0, i64::MAX)
    }

    pub fn findings_between(&self, check: &str, host: &str, scoped: bool, after: i64, upto: i64) -> Result<Vec<Finding>> {
        let scope = if scoped { format!(" AND {SCOPE_FN}(f.host, f.target)") } else { String::new() };
        let rows = self
            .conn
            .prepare_cached(&format!(
                "SELECT d.flow_id, d.check_id, d.severity, d.detail FROM findings d JOIN flows f ON f.id = d.flow_id
                 WHERE d.check_id = ?1 AND f.host = ?2 AND d.flow_id > ?3 AND d.flow_id <= ?4{scope} ORDER BY d.flow_id, d.id",
            ))?
            .query_map(params![check, host, after, upto], finding_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// 1 フローの検出（重い順）。
    pub fn findings_of(&self, flow_id: i64) -> Result<Vec<Finding>> {
        let rows = self
            .conn
            .prepare_cached(
                "SELECT flow_id, check_id, severity, detail FROM findings WHERE flow_id = ?1 ORDER BY severity DESC, id",
            )?
            .query_map([flow_id], finding_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// パッシブチェックの進み具合 (調べ終えた数, 全体)。
    pub fn passive_progress(&self) -> Result<(i64, i64)> {
        let upto = self.passive_upto()?;
        Ok(self.conn.query_row(
            "SELECT CASE WHEN ?1 >= IFNULL((SELECT MAX(id) FROM flows), 0)
                         THEN total ELSE (SELECT COUNT(*) FROM flows WHERE id <= ?1) END, total
             FROM (SELECT COUNT(*) AS total FROM flows)",
            [upto],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }
}
