//! Text for a terminal or a log: nothing in it moves the cursor or hides a part.

/// The text as a terminal may show it: a character that moves the cursor, changes the display
/// or the direction of the text is written as `\\u` and its number (in JSON the same
/// character). Lines stay lines. Values from a list or a runtime may carry such characters.
pub fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        // All of them have four hexadecimal digits, so the form is also right in JSON.
        let hidden = (c.is_control() && c != '\n')
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if hidden {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The same as one line, whatever the parts carry.
pub fn visible_line(s: &str) -> String {
    visible(s).replace('\n', "\\u000a")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_moves_the_cursor() {
        let t = "a\u{1b}[2K\rb\u{9b}1G\u{7f}\u{202e}\u{61c}\u{2028}c\nd \u{fc}";
        let v = "a\\u001b[2K\\u000db\\u009b1G\\u007f\\u202e\\u061c\\u2028c\nd \u{fc}";
        assert_eq!(visible(t), v);
        assert_eq!(visible_line(t), v.replace('\n', "\\u000a"));
    }
}
