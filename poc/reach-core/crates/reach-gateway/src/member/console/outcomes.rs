//! What became of a change that a page asked for, for a page that did not get the answer.
//!
//! Each change comes with a name of its own. While it runs, and for a while after it, the server knows what became of it, so a page
//! whose answer was cut off on the way asks instead of guessing. A name the server does not know has not arrived; asking about it
//! takes it, so that a change which arrives late is refused and the page can say for certain that nothing was changed.
//!
//! Names are kept in memory only and belong to one person. After a restart a page gets no answer about an older one.
use super::api::{Answer, Refused};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const HEADER: &str = "x-reach-request";
/// How long an outcome is known, and how many of one person. What a page asks about is a minute old at most.
const KEPT_MS: u64 = 10 * 60_000;
const EACH: usize = 64;
/// What the two clocks may differ over the time in question.
const START: u64 = 2_000;

enum State {
    Running,
    /// The answer. Where it holds a secret that is shown once, only that it was done.
    Done(StatusCode, Option<Value>),
    /// The page was told that it never arrived.
    Never,
    /// It broke off. How far it came is not known.
    Lost,
}

type Kept = HashMap<String, Vec<(String, u64, State)>>;

/// The outcomes since this server started, and when that was.
#[derive(Clone)]
pub(super) struct Outcomes(Arc<Mutex<Kept>>, u64);

/// A change under way. Dropped without an answer, it is one whose outcome is not known.
pub(super) struct Running {
    outcomes: Outcomes,
    person: String,
    id: String,
    secret: bool,
    told: bool,
}

fn valid(id: &str) -> bool {
    id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn repeated() -> Refused {
    Refused::new(
        StatusCode::CONFLICT,
        "STALE",
        "This request was sent before. It was not done a second time. Look at the page again.",
    )
}

impl Outcomes {
    pub(super) fn new(now: u64) -> Self {
        Self(Arc::default(), now)
    }

    fn of<T>(
        &self,
        person: &str,
        now: u64,
        act: impl FnOnce(&mut Vec<(String, u64, State)>) -> T,
    ) -> T {
        let mut kept = self.0.lock().unwrap();
        kept.retain(|_, rows| {
            rows.retain(|(_, at, state)| {
                matches!(state, State::Running) || now.saturating_sub(*at) < KEPT_MS
            });
            !rows.is_empty()
        });
        let rows = kept.entry(person.to_owned()).or_default();
        let result = act(rows);
        while rows.len() > EACH {
            let oldest = rows
                .iter()
                .position(|(_, _, state)| !matches!(state, State::Running))
                .unwrap_or(0);
            rows.remove(oldest);
        }
        result
    }

    /// Takes the name of a change that is about to be made. `None` when it has none.
    pub(super) fn begin(
        &self,
        person: &str,
        headers: &HeaderMap,
        now: u64,
        secret: bool,
    ) -> Result<Option<Running>, Refused> {
        let Some(id) = headers.get(HEADER) else {
            return Ok(None);
        };
        let id = id.to_str().ok().filter(|id| valid(id));
        let id = id.ok_or_else(|| Refused::invalid("Invalid request."))?;
        self.of(person, now, |rows| {
            if rows.iter().any(|(own, _, _)| own == id) {
                return Err(repeated());
            }
            rows.push((id.to_owned(), now, State::Running));
            Ok(())
        })?;
        Ok(Some(Running {
            outcomes: self.clone(),
            person: person.to_owned(),
            id: id.to_owned(),
            secret,
            told: false,
        }))
    }

    /// What became of it, for the page. `age` is how long ago the page sent it, in milliseconds: when that was before this server
    /// started, the one before may have taken it.
    pub(super) fn ask(&self, person: &str, now: u64, input: &Value) -> Answer {
        let id = input["id"].as_str().filter(|id| valid(id));
        let id = id.ok_or_else(|| Refused::invalid("Invalid request."))?;
        let age = input["age"].as_u64();
        let age = age.ok_or_else(|| Refused::invalid("Invalid request."))?;
        let before = now.saturating_sub(self.1) <= age.saturating_add(START);
        Ok(self.of(person, now, |rows| {
            match rows.iter().find(|(own, _, _)| own == id) {
                Some((_, _, State::Running)) => json!({"state": "running"}),
                Some((_, _, State::Done(status, Some(answer)))) => {
                    json!({"state": "done", "status": status.as_u16(), "answer": answer})
                }
                Some((_, _, State::Done(..) | State::Lost)) => json!({"state": "unknown"}),
                Some((_, _, State::Never)) => json!({"state": "never"}),
                None if before => json!({"state": "unknown"}),
                None => {
                    rows.push((id.to_owned(), now, State::Never));
                    json!({"state": "never"})
                }
            }
        }))
    }
}

impl Running {
    pub(super) fn done(mut self, status: StatusCode, answer: &Value, now: u64) {
        self.told = true;
        let answer = (!self.secret || !status.is_success()).then(|| answer.clone());
        self.settle(State::Done(status, answer), now);
    }

    fn settle(&self, state: State, now: u64) {
        self.outcomes.of(&self.person, now, |rows| {
            if let Some(row) = rows.iter_mut().find(|(own, _, _)| *own == self.id) {
                (row.1, row.2) = (now, state);
            }
        });
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.told {
            let mut kept = self.outcomes.0.lock().unwrap();
            let row = kept
                .get_mut(&self.person)
                .and_then(|rows| rows.iter_mut().find(|(own, _, _)| *own == self.id));
            if let Some(row) = row {
                row.2 = State::Lost;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "3f1c2f6e-0f3b-4b8a-9a51-2d1f0a9c7e11";
    const TWO: &str = "3f1c2f6e-0f3b-4b8a-9a51-2d1f0a9c7e12";

    fn named(id: &str) -> HeaderMap {
        HeaderMap::from_iter([(HEADER.parse().unwrap(), id.parse().unwrap())])
    }
    fn state(outcomes: &Outcomes, person: &str, now: u64, id: &str) -> Value {
        outcomes
            .ask(person, now, &json!({ "id": id, "age": 0 }))
            .unwrap()
    }

    #[test]
    fn a_page_that_lost_the_answer_learns_what_became_of_its_change() {
        let outcomes = Outcomes::new(0);
        let run = outcomes
            .begin("rick", &named(ONE), 0, false)
            .unwrap()
            .unwrap();
        assert_eq!(state(&outcomes, "rick", 1, ONE)["state"], "running");
        assert!(outcomes.begin("rick", &named(ONE), 1, false).is_err());
        run.done(StatusCode::OK, &json!({"id": "s1"}), 2);
        assert_eq!(
            state(&outcomes, "rick", 3, ONE),
            json!({"state": "done", "status": 200, "answer": {"id": "s1"}})
        );
        assert!(
            outcomes.begin("rick", &named(ONE), 4, false).is_err(),
            "never twice"
        );
        assert_eq!(
            state(&outcomes, "eve", 60_000, ONE)["state"],
            "never",
            "not hers to know"
        );
        // One that broke off, and one whose answer is shown once.
        drop(outcomes.begin("rick", &named(TWO), 5, false).unwrap());
        assert_eq!(state(&outcomes, "rick", 6, TWO)["state"], "unknown");
        let run = outcomes
            .begin("ann", &named(ONE), 5, true)
            .unwrap()
            .unwrap();
        run.done(StatusCode::OK, &json!({"codes": ["secret"]}), 6);
        assert_eq!(state(&outcomes, "ann", 7, ONE), json!({"state": "unknown"}));
    }

    #[test]
    fn one_that_never_came_is_refused_when_it_still_does() {
        let outcomes = Outcomes::new(0);
        assert_eq!(
            state(&outcomes, "rick", 1, ONE)["state"],
            "unknown",
            "the server just started"
        );
        let t: u64 = 60_000;
        let old = json!({"id": ONE, "age": t});
        assert_eq!(outcomes.ask("rick", t, &old).unwrap()["state"], "unknown");
        assert_eq!(state(&outcomes, "rick", t, ONE)["state"], "never");
        assert!(outcomes.begin("rick", &named(ONE), t, false).is_err());
        assert!(outcomes
            .begin("rick", &HeaderMap::new(), 1, false)
            .unwrap()
            .is_none());
        assert!(outcomes.begin("rick", &named("x"), 1, false).is_err());
        // Somebody who asks a lot loses the oldest of their own, and nobody else's.
        let run = outcomes.begin("ann", &named(ONE), 1, false).unwrap();
        for n in 0..200 {
            let id = format!("3f1c2f6e-0f3b-4b8a-9a51-2d1f0a9c{n:04x}");
            state(&outcomes, "rick", t, &id);
        }
        assert_eq!(outcomes.0.lock().unwrap()["rick"].len(), EACH);
        assert!(run.is_some() && state(&outcomes, "ann", t, ONE)["state"] == "running");
    }
}
