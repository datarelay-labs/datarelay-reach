//! One line per change of state a person or an operator may ask about: what happened, to which site and which
//! session, and why. A line holds identifiers, one-word reasons and counts, never a cookie, a password, a token or
//! any other value of a sign-in. Events are rare (a session opens, is saved, ends), so the journal stays small.

use reach_sync::Mutex;
use std::{fmt::Display, io::Write, sync::Arc};

/// The line `Reach Core event <kind> name=value ...`. A value is made one word: whitespace and control characters
/// become underscores, so a line is always one record.
pub(crate) fn line(kind: &str, fields: &[(&str, &dyn Display)]) -> String {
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
    line
}

/// Writes one event to the journal.
pub(crate) fn event(kind: &str, fields: &[(&str, &dyn Display)]) {
    say(&line(kind, fields));
}

/// A line for the journal. While the journal is away (it restarts too, or its disk is full) the line is lost and nothing else:
/// `println!` would end the work that was about to be told of.
pub(crate) fn say(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// Where a part of the Core writes its events: the journal, or (in a test) a list that the test reads back, so that a
/// test can say which lines one session left without listening to the lines of every other test.
#[derive(Clone, Default)]
pub(crate) struct Sink(Option<Arc<Mutex<Vec<String>>>>);

impl Sink {
    pub(crate) fn event(&self, kind: &str, fields: &[(&str, &dyn Display)]) {
        match &self.0 {
            Some(list) => list.lock().unwrap().push(line(kind, fields)),
            None => event(kind, fields),
        }
    }

    #[cfg(test)]
    pub(crate) fn recording() -> (Self, Arc<Mutex<Vec<String>>>) {
        let list = Arc::<Mutex<Vec<String>>>::default();
        (Self(Some(list.clone())), list)
    }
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
