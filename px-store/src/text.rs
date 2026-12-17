//! 文字列を、文字の途中で切らずに扱うための小さな関数。

/// `i` 以下で最も近い文字の境界。
pub(crate) fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// `max` バイト以下に、文字の途中で切らないように切り詰める。
pub fn truncate_str(s: &str, max: usize) -> &str {
    if s.len() <= max { s } else { &s[..floor_char_boundary(s, max)] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_at_char_boundary() {
        assert_eq!(truncate_str("あい", 6), "あい");
        assert_eq!(truncate_str("あい", 5), "あ");
        assert_eq!(truncate_str("あい", 2), "");
        assert_eq!(truncate_str("abc", 10), "abc");
    }
}
