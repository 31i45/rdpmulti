//! 固定版式输出。一行一个事实，键值按显示宽度对齐，颜色只给结果行。

use std::io::{IsTerminal, Write};

pub struct Row {
    pub key: String,
    pub value: String,
}

pub struct Report {
    pub title: String,
    pub right: String,
    pub rows: Vec<Row>,
    pub result: (String, bool),
}

const WIDTH: usize = 56;

pub fn emit(report: &Report) {
    let is_tty = std::io::stdout().is_terminal();
    let color = std::env::var_os("NO_COLOR").is_none() && is_tty;
    let key_w = report
        .rows
        .iter()
        .map(|r| disp_width(&r.key))
        .chain(std::iter::once(disp_width("结果")))
        .max()
        .unwrap_or(4)
        .max(4);

    let mut out = String::new();
    out.push('\n');

    let title_w = disp_width(&report.title);
    out.push_str("  ");
    out.push_str(&report.title);
    let used = 2 + title_w;
    let right_w = disp_width(&report.right);
    if right_w > 0 {
        let gap = WIDTH.saturating_sub(used + right_w).max(2);
        out.push_str(&" ".repeat(gap));
        out.push_str(&report.right);
    }
    out.push_str("\n\n");

    for row in &report.rows {
        out.push_str("  ");
        out.push_str(&row.key);
        out.push_str(&" ".repeat(key_w.saturating_sub(disp_width(&row.key)) + 2));
        out.push_str(&row.value);
        out.push('\n');
    }

    out.push('\n');
    out.push_str("  ");
    out.push_str("结果");
    out.push_str(&" ".repeat(key_w.saturating_sub(disp_width("结果")) + 2));
    if color {
        let c = if report.result.1 {
            "\x1b[32m"
        } else {
            "\x1b[31m"
        };
        out.push_str(c);
        out.push_str(&report.result.0);
        out.push_str("\x1b[0m");
    } else {
        out.push_str(&report.result.0);
    }
    out.push_str("\n\n");

    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
}

/// 终端显示宽度：CJK 与全角符号按 2 列计。
pub fn disp_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

fn char_width(c: char) -> usize {
    let u = c as u32;
    let wide = matches!(u,
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE6F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1FAFF
    );
    if wide {
        2
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cjk_is_double_width() {
        assert_eq!(disp_width("结果"), 4);
        assert_eq!(disp_width("abc"), 3);
        assert_eq!(disp_width("RDP 多会话"), 10);
    }
}
