//! 画面に出す値の書式（日時・サイズ・バイナリの hexdump）。

use std::fmt::Write;
use std::sync::OnceLock;

use time::{OffsetDateTime, UtcOffset};

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// ローカルのタイムゾーンを読んでおく。OS によっては複数スレッドになる前でないと読めないので、起動直後に呼ぶ。
pub fn init_local_offset() {
    let _ = LOCAL_OFFSET.set(UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC));
}

fn local(us: i64) -> OffsetDateTime {
    let offset = *LOCAL_OFFSET.get_or_init(|| UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC));
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset)
}

/// `2026-10-08 12:34:56.789`（ローカル時刻）
pub fn format_datetime(us: i64) -> String {
    let t = local(us);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// 一覧用の短い表記 `10-08 12:34:56`
pub fn format_time_short(us: i64) -> String {
    let t = local(us);
    format!("{:02}-{:02} {:02}:{:02}:{:02}", t.month() as u8, t.day(), t.hour(), t.minute(), t.second())
}

/// 時刻だけ `12:34:56.789`
pub fn format_clock(us: i64) -> String {
    let t = local(us);
    format!("{:02}:{:02}:{:02}.{:03}", t.hour(), t.minute(), t.second(), t.millisecond())
}

pub fn human_size(n: i64) -> String {
    match n {
        n if n < 1024 => format!("{n}"),
        n if n < 1024 * 1024 => format!("{:.1}K", n as f64 / 1024.0),
        n => format!("{:.1}M", n as f64 / (1024.0 * 1024.0)),
    }
}

/// `data` を 1 行 16 バイトの hexdump にして `out` に足す。
pub(crate) fn hexdump(out: &mut String, data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:08x}  ", i * 16);
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => {
                    let _ = write!(out, "{b:02x} ");
                }
                None => out.push_str("   "),
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        out.extend(chunk.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }));
        out.push_str("|\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_format() {
        // 並列テストで共有するタイムゾーンを変更せず、ローカル時刻で 10:34:56.789 になる入力にする。
        let offset_us = i64::from(local(0).offset().whole_seconds()) * 1_000_000;
        let us = 1_791_455_696_789_000 - offset_us;
        assert_eq!(format_datetime(us), "2026-10-08 10:34:56.789");
        assert_eq!(format_time_short(us), "10-08 10:34:56");
        assert_eq!(format_clock(us), "10:34:56.789");
    }
}
