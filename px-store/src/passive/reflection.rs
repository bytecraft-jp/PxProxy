//! 入力値の反射（パラメータの値が HTML にそのまま出ているか）

use super::{Ctx, Found, REFLECTED_INPUT, REFLECTED_UNESCAPED};

/// 反射を調べる値の長さの下限（短い値は偶然一致しやすい）
const MIN_REFLECTED: usize = 4;
/// 1 往復で出す数の上限（チェックごと）
const MAX_REFLECTED: usize = 3;

/// HTML の本文 `body` を調べる。
pub(super) fn scan(ctx: &Ctx<'_>, body: &str, found: &mut Found) {
    let (mut unescaped, mut plain) = (0, 0);
    for (name, value) in &ctx.params {
        if !worth_checking(value) || !body.contains(value.as_str()) {
            continue;
        }
        if value.contains(['<', '>', '"', '\'']) {
            if unescaped < MAX_REFLECTED {
                found.add(REFLECTED_UNESCAPED, format!("パラメータ {name}"));
                unescaped += 1;
            }
        } else if plain < MAX_REFLECTED {
            found.add(REFLECTED_INPUT, format!("パラメータ {name}"));
            plain += 1;
        }
    }
}

/// 数字だけ・真偽値など、ページに元からありそうな値は見ない。
fn worth_checking(value: &str) -> bool {
    value.chars().count() >= MIN_REFLECTED
        && !value.chars().all(|c| c.is_ascii_digit())
        && !["true", "false", "null"].iter().any(|v| value.eq_ignore_ascii_case(v))
}
