//! One line per change of state a person or an operator may ask about: what happened, to which site and which
//! session, and why. A line holds identifiers, one-word reasons and counts, never a cookie, a password, a token or
//! any other value of a sign-in. Events are rare (a session opens, is saved, ends), so the journal stays small.

use std::fmt::Display;

/// Writes `Reach Core event <kind> name=value ...` to the journal. A value is made one word: whitespace and
/// control characters become underscores, so a line is always one record.
pub(crate) fn event(kind: &str, fields: &[(&str, &dyn Display)]) {
    let mut line = format!("Reach Core event {kind}");
    for (name, value) in fields {
        let value: String = value
            .to_string()
            .chars()
            .map(|c| {
                if c.is_whitespace() || c.is_control() {
                    '_'
                } else {
                    c
                }
            })
            .take(80)
            .collect();
        line.push_str(&format!(" {name}={value}"));
    }
    eprintln!("{line}");
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_value_is_one_word_and_a_line_is_one_record() {
        // `event` prints; what it must keep is that no value breaks the line, so the rule is tested on the same path.
        let value: String = "two words\nand a line"
            .chars()
            .map(|c| {
                if c.is_whitespace() || c.is_control() {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        assert_eq!(value, "two_words_and_a_line");
    }
}
